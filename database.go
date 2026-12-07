package main

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	databaseNamePattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	databaseUserPattern = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
)

func mysqlOutput(sql string) ([]byte, error) {
	return command("mysql", []string{"--protocol=socket", "--batch", "--skip-column-names", "--binary-mode", "--default-character-set=utf8mb4"}, strings.NewReader(sql))
}

func mysql(sql string) error {
	_, err := mysqlOutput(sql)
	return err
}

func databaseUsers(sites []site) []string {
	var users []string
	for _, s := range sites {
		if s.Database && databaseUserPattern.MatchString(s.DatabaseUser()) {
			users = append(users, s.DatabaseUser())
		}
	}
	slices.Sort(users)
	return slices.Compact(users)
}

func validateDatabasePassword(password string) error {
	if strings.TrimSpace(password) == "" || len(password) > 255 || !utf8.ValidString(password) || strings.ContainsFunc(password, unicode.IsControl) {
		return fmt.Errorf("введите пароль до 255 байт без управляющих символов")
	}
	return nil
}

func mysqlAccount(login string) string { return "'" + login + "'@'localhost'" }

func mysqlPassword(statement, password string) error {
	password = strings.NewReplacer(`\`, `\\`, `'`, `''`).Replace(password)
	// Enforce backslash escaping in this connection, regardless of the server default.
	return mysql("SET SESSION sql_mode = '';\n" + statement + " IDENTIFIED BY '" + password + "';\n")
}

func mysqlClientOptions(login, password string) []byte {
	password = strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(password)
	return []byte(fmt.Sprintf("[client]\nuser=%s\npassword=\"%s\"\n", login, password))
}

func databaseGrantTarget(name string, partialRevokes bool) string {
	// MySQL 8.4 treats underscores in schema-wide grants as wildcards in its default mode.
	if !partialRevokes {
		name = strings.ReplaceAll(name, "_", `\_`)
	}
	return "`" + name + "`.*"
}

func rememberDatabasePassword(sites []site, login, password string) {
	for i := range sites {
		if sites[i].Database && sites[i].DatabaseUser() == login {
			sites[i].Password = password
		}
	}
}

func provisionDatabase(s *site, a action, sites []site, save func() error) (notice string, err error) {
	if s.Database {
		return "", fmt.Errorf("к этому сайту уже привязана база MySQL")
	}
	name := strings.TrimSpace(a.DBName)
	if !databaseNamePattern.MatchString(name) {
		return "", fmt.Errorf("имя базы должно содержать от 1 до 64 строчных латинских букв, цифр или подчёркиваний")
	}
	for _, other := range sites {
		if other.Database && other.DatabaseName() == name {
			return "", fmt.Errorf("база MySQL %s уже привязана к сайту", name)
		}
	}
	newUser := a.DBUser == ""
	login := a.DBUser
	var password string
	users := databaseUsers(sites)
	if newUser {
		password = a.DBPassword
		if err := validateDatabasePassword(password); err != nil {
			return "", err
		}
		login = strings.TrimSpace(a.NewDBUser)
		if !databaseUserPattern.MatchString(login) {
			return "", fmt.Errorf("логин MySQL должен содержать от 1 до 32 строчных латинских букв, цифр или подчёркиваний")
		}
		if slices.Contains(users, login) {
			return "", fmt.Errorf("пользователь MySQL %s уже существует: выберите его из списка", login)
		}
	} else {
		if !slices.Contains(users, login) {
			return "", fmt.Errorf("пользователь MySQL не найден в Webpanel")
		}
		// Reuse stored credentials for restores without changing the MySQL account.
		for _, other := range sites {
			if other.Database && other.DatabaseUser() == login && other.Password != "" {
				password = other.Password
				break
			}
		}
	}
	partialRevokes := false
	if strings.Contains(name, "_") {
		mode, err := mysqlOutput("SELECT @@GLOBAL.partial_revokes;\n")
		if err != nil {
			return "", err
		}
		partialRevokes = strings.TrimSpace(string(mode)) == "1"
	}
	account, grant := mysqlAccount(login), databaseGrantTarget(name, partialRevokes)
	if err := mysql("CREATE DATABASE `" + name + "` CHARACTER SET utf8mb4;"); err != nil {
		return "", err
	}
	createdUser, granted := false, false
	defer func() {
		if err == nil {
			return
		}
		var rollback error
		if createdUser {
			rollback = mysql("DROP USER " + account + ";")
		} else if granted {
			rollback = mysql("REVOKE ALL ON " + grant + " FROM " + account + ";")
		}
		rollback = errors.Join(rollback, mysql("DROP DATABASE `"+name+"`;"))
		if rollback != nil {
			err = errors.Join(err, fmt.Errorf("откат создания базы: %w", rollback))
		}
	}()
	if newUser {
		if err := mysqlPassword("CREATE USER "+account, password); err != nil {
			return "", fmt.Errorf("MySQL не смог создать пользователя %s. Проверьте, что логин свободен и пароль подходит требованиям сервера", login)
		}
		createdUser = true
	}
	if err := mysql("GRANT ALL ON " + grant + " TO " + account + ";"); err != nil {
		return "", err
	}
	granted = true
	s.Database, s.DBName, s.DBUser = true, name, login
	s.Password = password
	if err := save(); err != nil {
		return "", err
	}
	return fmt.Sprintf("База MySQL %s создана для пользователя %s", name, login), nil
}

func changeDatabasePassword(s *site, password string, sites []site, save func() error) (string, error) {
	if !s.Database {
		return "", fmt.Errorf("сначала создайте базу данных")
	}
	if err := validateDatabasePassword(password); err != nil {
		return "", err
	}
	login, old := s.DatabaseUser(), s.Password
	statement := "ALTER USER " + mysqlAccount(login)
	if err := mysqlPassword(statement, password); err != nil {
		return "", fmt.Errorf("MySQL не смог изменить пароль пользователя %s. Проверьте требования сервера к паролю", login)
	}
	rememberDatabasePassword(sites, login, password)
	if err := save(); err != nil {
		if rollback := mysqlPassword(statement, old); rollback != nil {
			return "", fmt.Errorf("не удалось вернуть прежний пароль MySQL; повторите смену пароля после устранения ошибки SQLite: %w", err)
		}
		return "", err
	}
	return fmt.Sprintf("Пароль пользователя MySQL %s обновлён", login), nil
}
