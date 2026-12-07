package main

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func certificateDomains(s site, wildcard bool) []string {
	if !wildcard {
		return names(s)
	}
	requested := []string{s.Domain, "*." + s.Domain}
	for _, alias := range s.Aliases {
		// Let’s Encrypt rejects explicit names already covered by a wildcard in the order.
		label, covered := strings.CutSuffix(alias, "."+s.Domain)
		if !covered || strings.Contains(label, ".") {
			requested = append(requested, alias)
		}
	}
	return requested
}

func issueCertificate(s site, email string, wildcard bool) error {
	requested := certificateDomains(s, wildcard)
	args := []string{"certonly", "--non-interactive", "--agree-tos", "--email", email, "--cert-name", s.ID, "--renew-with-new-domains", "--keep-until-expiring"}
	timeout := 4 * time.Minute
	if wildcard {
		config := filepath.Join(settings, "certbot-dns", s.Domain+".ini")
		if _, err := os.Stat(config); err != nil {
			return fmt.Errorf("для wildcard настройте DNS-плагин Certbot и его конфигурацию %s: %w", config, err)
		}
		args = append(args, "--config", config, "--preferred-challenges", "dns")
		timeout = 20 * time.Minute
	} else {
		args = append(args, "--webroot", "-w", acmeRoot, "--preferred-challenges", "http")
	}
	for _, name := range requested {
		args = append(args, "-d", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, err := run(ctx, "certbot", args, nil, nil)
	if err != nil {
		if wildcard {
			return fmt.Errorf("проверьте настройки DNS-плагина Certbot и доступ к DNS-зонам запрошенных имён: %w", err)
		}
		return fmt.Errorf("проверьте, что DNS доменов указывает на VPS и порт 80 доступен: %w", err)
	}
	return nil
}

func (w *worker) remote(s site) string {
	return "webpanel-drive:Webpanel/" + w.panelDomain + "/" + s.DatabaseName() + "/"
}

func drive(ctx context.Context, args ...string) ([]byte, error) {
	return run(ctx, "rclone", append([]string{"--config", filepath.Join(settings, "rclone.conf"), "--retries", "2"}, args...), nil, nil)
}

func archiveHash(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func (w *worker) backup(s *site, save func() error) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	if _, err := os.Stat(filepath.Join(settings, "rclone.conf")); err != nil {
		return fmt.Errorf("подключите Google Диск по инструкции установки")
	}
	dir, err := os.MkdirTemp(dataDir, "backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	compressed, err := os.Create(filepath.Join(dir, "db.sql.gz"))
	if err != nil {
		return err
	}
	dumpErr := dumpDatabaseSQL(ctx, s.DatabaseName(), compressed)
	for _, err := range []error{dumpErr, compressed.Close()} {
		if err != nil {
			return err
		}
	}
	name := time.Now().UTC().Format("20060102T150405Z") + "-" + token(6) + ".sql.gz.age"
	archive := filepath.Join(dir, name)
	if _, err := run(ctx, "age", []string{"-R", filepath.Join(settings, "backup-recipient.txt"), "-o", archive, compressed.Name()}, nil, nil); err != nil {
		return err
	}
	hash, err := archiveHash(archive)
	if err != nil {
		return err
	}
	remote := w.remote(*s)
	if _, err := drive(ctx, "copyto", "--immutable", archive, remote+name); err != nil {
		return err
	}
	if s.BackupHashes == nil {
		s.BackupHashes = map[string]string{}
	}
	s.BackupHashes[name] = hash
	s.Backups = append([]string{name}, s.Backups...)
	s.BackupError = ""
	if err := save(); err != nil {
		return err
	}
	for len(s.Backups) > s.Keep {
		old := s.Backups[len(s.Backups)-1]
		if _, err := drive(ctx, "deletefile", remote+old); err != nil {
			found, err := drive(ctx, "lsf", "--files-only", "--include", old, remote)
			if err != nil || strings.TrimSpace(string(found)) != "" {
				return fmt.Errorf("копия загружена, не удалось удалить старую: %s", old)
			}
		}
		s.Backups = s.Backups[:len(s.Backups)-1]
		delete(s.BackupHashes, old)
	}
	return nil
}

func (w *worker) restore(s site, archive string) (string, error) {
	if !s.Database || !archivePattern.MatchString(archive) {
		return "", fmt.Errorf("выберите копию этой базы")
	}
	expected := s.BackupHashes[archive]
	if expected == "" {
		return "", fmt.Errorf("копия этой базы не найдена")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	dir, err := os.MkdirTemp(dataDir, "restore-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	archivePath, compressedPath := filepath.Join(dir, archive), filepath.Join(dir, "db.sql.gz")
	if _, err := drive(ctx, "copyto", w.remote(s)+archive, archivePath); err != nil {
		return "", err
	}
	if actual, err := archiveHash(archivePath); err != nil || actual != expected {
		return "", fmt.Errorf("контрольная сумма файла на Google Диске отличается от исходной")
	}
	if _, err := run(ctx, "age", []string{"-d", "-i", filepath.Join(settings, "backup-key.txt"), "-o", compressedPath, archivePath}, nil, nil); err != nil {
		return "", err
	}
	compressed, err := os.Open(compressedPath)
	if err != nil {
		return "", err
	}
	defer compressed.Close()
	zip, err := gzip.NewReader(compressed)
	if err != nil {
		return "", err
	}
	defer zip.Close()
	name := s.ID + "r" + token(6)
	credentials := filepath.Join(dir, "mysql.cnf")
	if err := os.WriteFile(credentials, mysqlClientOptions(s.DatabaseUser(), s.Password), 0600); err != nil {
		return "", err
	}
	if err := mysql("CREATE DATABASE `" + name + "` CHARACTER SET utf8mb4;"); err != nil {
		return "", err
	}
	account := mysqlAccount(s.DatabaseUser())
	if err := mysql(fmt.Sprintf("GRANT ALL ON `%s`.* TO %s;", name, account)); err != nil {
		if cleanup := mysql("DROP DATABASE `" + name + "`;"); cleanup != nil {
			log.Print(cleanup)
		}
		return "", err
	}
	if _, err := run(ctx, "mysql", []string{"--defaults-file=" + credentials, "--no-login-paths", "--protocol=socket", "--batch", "--binary-mode", "--local-infile=0", name}, zip, nil); err != nil {
		if cleanup := mysql(fmt.Sprintf("REVOKE ALL ON `%s`.* FROM %s;", name, account)); cleanup != nil {
			log.Print(cleanup)
		}
		if cleanup := mysql("DROP DATABASE `" + name + "`;"); cleanup != nil {
			log.Print(cleanup)
		}
		return "", err
	}
	return name, nil
}
