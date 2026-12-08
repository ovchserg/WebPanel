package main

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestDatabaseAccountsAndCredentials(t *testing.T) {
	sites := []site{
		{ID: "wp0123456789ab", Database: true, Password: "legacy"},
		{DBName: "site_db", DBUser: "app_user", Database: true, Password: "old"},
		{DBName: "other_db", DBUser: "app_user", Database: true, Password: "old", DeletedAt: "archived"},
		{ID: "nodatabase"},
	}
	if sites[0].DatabaseName() != sites[0].ID || sites[0].DatabaseUser() != sites[0].ID ||
		!slices.Equal(databaseUsers(sites), []string{"app_user", sites[0].ID}) {
		t.Fatal("incorrect MySQL names or user list")
	}
	password := ` space с #;\'" `
	if err := validateDatabasePassword(password); err != nil {
		t.Fatal(err)
	}
	if got := string(mysqlClientOptions("app_user", password)); got != "[client]\nuser=app_user\npassword=\""+` space с #;\\'\" `+"\"\n" {
		t.Fatalf("incorrect option-file quoting: %q", got)
	}
	rememberDatabasePassword(sites, "app_user", password)
	if sites[0].Password != "legacy" || sites[1].Password != password || sites[2].Password != password || sites[3].Password != "" {
		t.Fatal("password was not updated for exactly the sites using this MySQL account")
	}
	for _, p := range []string{"", "   ", "before\nafter", "before\x00after", strings.Repeat("x", 256)} {
		if validateDatabasePassword(p) == nil {
			t.Error("accepted an invalid database password")
		}
	}
	if databaseGrantTarget("site_db", false) != "`site\\_db`.*" || databaseGrantTarget("site_db", true) != "`site_db`.*" {
		t.Fatal("schema names in grants must be literal with and without partial revokes")
	}
}

func TestCreateRemoteDatabaseUser(t *testing.T) {
	const password = `secret ' \ password`
	const lookup = "SELECT @@GLOBAL.partial_revokes, EXISTS(SELECT 1 FROM mysql.user WHERE BINARY User = 'remote_user') FROM information_schema.SCHEMATA WHERE BINARY SCHEMA_NAME = 0x6170705f25606462;"
	const create = "SET SESSION sql_mode = '';\nCREATE USER 'remote_user'@'%' IDENTIFIED BY 'secret '' \\\\ password' REQUIRE SSL;\n"
	const grant = "GRANT ALL ON `app\\_\\%``db`.* TO 'remote_user'@'%';"
	const literalGrant = "GRANT ALL ON `app_%``db`.* TO 'remote_user'@'%';"
	const drop = "DROP USER 'remote_user'@'%';"
	for _, tt := range []struct {
		name, output, failure, secondFailure, wantError string
		statements                                      []string
	}{
		{name: "escaped name", output: "0\t0\n", statements: []string{lookup, create, grant}},
		{name: "literal name", output: "1\t0\n", statements: []string{lookup, create, literalGrant}},
		{name: "duplicate login for any host", output: "0\t1\n", wantError: "уже используется. Укажите другой логин", statements: []string{lookup}},
		{name: "missing database", wantError: "не найдена", statements: []string{lookup}},
		{name: "create failure", output: "0\t0\n", failure: create, wantError: "не смог создать", statements: []string{lookup, create}},
		{name: "grant failure", output: "0\t0\n", failure: grant, wantError: "удалён", statements: []string{lookup, create, grant, drop}},
		{name: "rollback failure", output: "0\t0\n", failure: grant, secondFailure: drop, wantError: "не удалось выдать права и удалить", statements: []string{lookup, create, grant, drop}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := action{DBName: "app_%`db", NewDBUser: "remote_user", DBPassword: password}
			var statements []string
			notice, err := createRemoteDatabaseUser(a, func(sql string) ([]byte, error) {
				statements = append(statements, sql)
				switch sql {
				case tt.failure, tt.secondFailure:
					return nil, errors.New(password)
				case lookup:
					return []byte(tt.output), nil
				default:
					return nil, nil
				}
			})
			if !slices.Equal(statements, tt.statements) {
				t.Fatalf("unexpected MySQL statements: %q", statements)
			}
			if tt.wantError == "" {
				if err != nil || !strings.Contains(notice, "remote_user@%") || strings.Contains(notice, password) {
					t.Fatalf("unexpected success result: %q, %v", notice, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.wantError) || strings.Contains(err.Error(), password) {
				t.Fatalf("unexpected failure: %v", err)
			}
		})
	}
}

func TestRejectInvalidRemoteDatabaseUser(t *testing.T) {
	for _, a := range []action{
		{DBName: "MySQL", NewDBUser: "remote_user", DBPassword: "test-password"},
		{DBName: "site_db", NewDBUser: "bad'login", DBPassword: "test-password"},
		{DBName: "site_db", NewDBUser: "remote_user"},
	} {
		if _, err := createRemoteDatabaseUser(a, func(string) ([]byte, error) {
			t.Fatal("invalid request reached MySQL")
			return nil, nil
		}); err == nil {
			t.Error("invalid request succeeded")
		}
	}
}

func TestRejectInvalidDatabaseCreation(t *testing.T) {
	sites := []site{{DBName: "site_db", DBUser: "app_user", Database: true, DeletedAt: "archived"}, {}}
	for _, a := range []action{
		{DBName: "site_db", DBUser: "app_user", DBPassword: "password"},
		{DBName: "invalid`name", NewDBUser: "new_user", DBPassword: "password"},
		{DBName: "db", NewDBUser: "app_user", DBPassword: "password"},
		{DBName: "db", DBUser: "root", DBPassword: "password"},
		{DBName: "db", NewDBUser: "new_user"},
	} {
		if _, err := provisionDatabase(&sites[1], a, sites, func() error { t.Fatal("invalid request saved state"); return nil }); err == nil {
			t.Error("invalid creation request succeeded")
		}
	}
}
