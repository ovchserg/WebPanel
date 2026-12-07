package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	settings  = "/etc/webpanel"
	dataDir   = "/var/lib/webpanel"
	webRoot   = "/srv/webpanel/sites"
	acmeRoot  = "/var/www/webpanel-acme"
	rpcSocket = "/run/webpanel/control.sock"
)

func command(name string, args []string, input io.Reader) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	return run(ctx, name, args, input, nil)
}

func run(ctx context.Context, name string, args []string, input io.Reader, output io.Writer) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	if output == nil {
		output = &stdout
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = input, output, &stderr
	cmd.WaitDelay = 3 * time.Second
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if len(detail) > 1200 {
			detail = detail[:1200]
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%s: время ожидания истекло", name)
		}
		if detail == "" {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return nil, fmt.Errorf("%s: %s", name, detail)
	}
	return stdout.Bytes(), nil
}

func atomicWrite(path string, contents []byte, mode os.FileMode) error {
	return atomicWriteGroup(path, contents, mode, -1)
}

func atomicWriteGroup(path string, contents []byte, mode os.FileMode, gid int) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".webpanel-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(contents); err == nil && gid >= 0 {
		err = file.Chown(0, gid)
	}
	if err == nil {
		err = file.Chmod(mode)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func sitePath(s site) string {
	return filepath.Join(webRoot, s.Owner(), filepath.FromSlash(s.SFTPPath()))
}

func subdomainBase(s site) string {
	if s.User != "" {
		return filepath.Dir(sitePath(s))
	}
	return sitePath(s)
}

func validateSubdomainRoot(base, root string) error {
	if len(root) > 160 || !directoryPattern.MatchString(root) {
		return fmt.Errorf("укажите относительный путь к каталогу внутри сайта")
	}
	directory := base
	for _, part := range strings.Split(root, "/") {
		directory = filepath.Join(directory, part)
		info, err := os.Lstat(directory)
		if err != nil || !info.IsDir() {
			return fmt.Errorf("укажите существующий каталог внутри сайта без символьных ссылок")
		}
	}
	return nil
}

func certificatePath(id, file string) string { return filepath.Join("/etc/letsencrypt/live", id, file) }

func certificate(id string) *x509.Certificate {
	return readCertificate(certificatePath(id, "cert.pem"))
}

func (s site) tlsPath(file string) string {
	if s.HTTPSSettings().SelfSigned {
		return filepath.Join(settings, "site-tls", s.ID, s.SelfSigned, file)
	}
	return certificatePath(s.ID, file)
}

func readPanelIP() string {
	data, err := os.ReadFile(filepath.Join(settings, "ip-address"))
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		log.Print(err)
		return ""
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(data)))
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || ip.String() == "255.255.255.255" {
		log.Print("Некорректный IPv4-адрес в /etc/webpanel/ip-address")
		return ""
	}
	return ip.String()
}

func readCertificate(filename string) *x509.Certificate {
	contents, err := os.ReadFile(filename)
	if err != nil {
		return nil
	}
	block, _ := pem.Decode(contents)
	if block == nil {
		return nil
	}
	cert, _ := x509.ParseCertificate(block.Bytes)
	return cert
}

func covers(cert *x509.Certificate, domains []string) bool {
	if cert == nil {
		return false
	}
	for _, name := range domains {
		if cert.VerifyHostname(name) != nil {
			return false
		}
	}
	return true
}

func expiry(cert *x509.Certificate) string {
	if cert == nil {
		return "Ожидает выпуска"
	}
	if time.Now().After(cert.NotAfter) {
		return "Истёк " + cert.NotAfter.Format("02.01.2006")
	}
	return "До " + cert.NotAfter.Format("02.01.2006")
}

func certificateNames(cert *x509.Certificate, domains []string) []string {
	var matches []string
	if cert == nil {
		return matches
	}
	for _, name := range domains {
		if cert.VerifyHostname(name) == nil {
			matches = append(matches, name)
		}
	}
	return matches
}

func apacheConfig(s site, https []string) string {
	return apacheSiteConfig(s, https, false)
}

func apacheSiteConfig(s site, https []string, loopback bool) string {
	if !s.Enabled {
		return ""
	}
	settings := s.HTTPSSettings()
	var config strings.Builder
	directives := s.WebRules["apache"].directives("apache")
	writeHost := func(group siteHostGroup) {
		port, hosts, redirect := group.port, group.hosts, group.redirect
		bind, serverName := fmt.Sprintf("*:%d", port), hosts[0]
		if loopback {
			bind, serverName = "127.0.0.1:8080", "http://"+hosts[0]+":80"
			if port == 443 {
				bind, serverName = "127.0.0.1:8443", "https://"+hosts[0]+":443"
			}
		}
		fmt.Fprintf(&config, "<VirtualHost %s>\nServerName %s\n", bind, serverName)
		if len(hosts) > 1 {
			fmt.Fprintf(&config, "ServerAlias %s\n", strings.Join(hosts[1:], " "))
		}
		if loopback {
			allowed := make([]string, 0, len(hosts))
			for _, host := range hosts {
				allowed = append(allowed, regexp.QuoteMeta(host))
			}
			fmt.Fprintf(&config, "Include /etc/webpanel/apache-proxy.conf\nRewriteCond %%{HTTP_HOST} !^(?:%s)$ [NC]\nRewriteRule ^ - [R=421,L]\n", strings.Join(allowed, "|"))
		}
		fmt.Fprintf(&config, "ErrorLog /var/log/apache2/%s-error.log\nCustomLog /var/log/apache2/%s-access.log combined\n", s.ID, s.ID)
		if port == 443 {
			fmt.Fprintf(&config, "SSLEngine on\nSSLCertificateFile %s\nSSLCertificateKeyFile %s\n", s.tlsPath("fullchain.pem"), s.tlsPath("privkey.pem"))
			if settings.HTTP2 && !loopback {
				config.WriteString("Protocols h2 http/1.1\n")
			} else if s.HTTPS != nil || loopback {
				config.WriteString("Protocols http/1.1\n")
			}
			if settings.HSTS && !loopback {
				config.WriteString("Header onsuccess unset Strict-Transport-Security\nHeader always set Strict-Transport-Security \"max-age=86400\"\n")
			}
		} else if redirect {
			fmt.Fprintf(&config, "RedirectMatch 301 ^/(?!\\.well-known/acme-challenge/)(.*)$ https://%s/$1\n</VirtualHost>\n", hosts[0])
			return
		}
		root := filepath.Join(sitePath(s), filepath.FromSlash(s.Root))
		symlinks := "-FollowSymLinks -SymLinksIfOwnerMatch"
		base := subdomainBase(s)
		if group.subdomainRoot != "" {
			root = filepath.Join(base, filepath.FromSlash(group.subdomainRoot))
		}
		if s.User != "" || group.subdomainRoot != "" {
			fmt.Fprintf(&config, "<Directory \"%s\">\n    Options %s\n    AllowOverride None\n</Directory>\n", base, symlinks)
		}
		fallback := ""
		if s.Front {
			fallback = "    FallbackResource /index.php\n"
		}
		include := ""
		if group.subdomainRoot == "" {
			include = fmt.Sprintf("IncludeOptional %s\n", siteApacheIncludePath(s.Domain)) + directives
		}
		fmt.Fprintf(&config, `DocumentRoot "%s"
<Directory "%s">
    Options -Indexes -ExecCGI -Includes %s
    AllowOverride None
    AllowOverrideList DirectoryIndex Redirect RedirectMatch
    Require all granted
%s</Directory>
<FilesMatch "(?i)\.php$">
    SetHandler "proxy:unix:/run/php/%s.sock|fcgi://localhost/"
</FilesMatch>
<FilesMatch "^\.">
    Require all denied
</FilesMatch>
<LocationMatch "/\.(?!well-known/acme-challenge/)">
    Require all denied
</LocationMatch>
%s</VirtualHost>
`, root, root, symlinks, fallback, s.ID, include)
	}
	for _, group := range siteHostGroups(s, https) {
		if loopback && group.redirect {
			continue
		}
		writeHost(group)
	}
	return config.String()
}

func fpmConfig(s site) string {
	return fmt.Sprintf(`[%s]
user = %s
group = %s
listen = /run/php/%s.sock
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = ondemand
pm.max_children = 8
pm.process_idle_timeout = 15s
chdir = %s
clear_env = yes
security.limit_extensions = .php
`, s.ID, s.Owner(), s.Owner(), s.ID, sitePath(s))
}

func provisionSite(s site, newUser bool, commit func() error) (err error) {
	login := s.Owner()
	chroot := filepath.Join(webRoot, login)
	www := sitePath(s)
	createdUser := false
	var createdDirs []string
	makeDir := func(path string, mode os.FileMode) error {
		if err := os.Mkdir(path, mode); err != nil {
			return err
		}
		createdDirs = append(createdDirs, path)
		return nil
	}
	defer func() {
		if err == nil {
			return
		}
		var cleanup error
		for i := len(createdDirs) - 1; i >= 0; i-- {
			cleanup = errors.Join(cleanup, os.Remove(createdDirs[i]))
		}
		if createdUser && cleanup == nil {
			_, cleanup = command("userdel", []string{login}, nil)
		}
		if cleanup != nil {
			err = errors.Join(err, fmt.Errorf("откат создания сайта: %w", cleanup))
		}
	}()
	if newUser {
		if _, err := user.Lookup(login); err == nil {
			return fmt.Errorf("системный пользователь %s уже существует", login)
		} else if _, unknown := err.(user.UnknownUserError); !unknown {
			return err
		}
		if _, err := user.LookupGroup(login); err == nil {
			return fmt.Errorf("системная группа %s уже существует", login)
		} else if _, unknown := err.(user.UnknownGroupError); !unknown {
			return err
		}
		if _, err := os.Lstat(keyPath(login)); !os.IsNotExist(err) {
			if err != nil {
				return err
			}
			return fmt.Errorf("файл ключа SFTP для %s уже существует", login)
		}
		if err := makeDir(chroot, 0755); err != nil {
			return err
		}
		if _, err := command("useradd", []string{"-M", "-U", "-G", "webpanel-sftp", "-d", "/", "-s", "/usr/sbin/nologin", login}, nil); err != nil {
			return err
		}
		createdUser = true
	}
	owner, err := user.Lookup(login)
	if err != nil {
		return err
	}
	if owner.Uid == "0" {
		return fmt.Errorf("некорректная настройка пользователя SFTP %s", login)
	}
	if err := validateSiteChroot(chroot); err != nil {
		return err
	}
	directory := filepath.Dir(www)
	if err := makeDir(directory, 0755); err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("каталог сайта %s уже существует", s.Domain)
		}
		return err
	}
	if err := makeDir(www, 0750); err != nil {
		return err
	}
	group, err := user.LookupGroup("www-data")
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(owner.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return err
	}
	if err := os.Chown(www, uid, gid); err != nil {
		return err
	}
	if err := os.Chmod(www, 0750|os.ModeSetgid); err != nil {
		return err
	}
	if err := os.Lchown(directory, uid, -1); err != nil {
		return err
	}
	return commit()
}

func migrateSiteDirectory(root string, s site, apply func(site, func() error) error) error {
	if s.User == "" {
		return nil
	}
	if name, err := domain(s.Domain); err != nil || name != s.Domain || !siteUserPattern.MatchString(s.User) {
		return fmt.Errorf("некорректный домен или владелец")
	}
	chroot := filepath.Join(root, s.User)
	if err := validateSiteChroot(chroot); err != nil {
		return err
	}

	directory := filepath.Join(chroot, s.Domain)
	info, err := os.Lstat(directory)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s должен быть обычным каталогом", directory)
	}
	ownedByRoot, err := rootOwns(directory)
	if err != nil || !ownedByRoot {
		return err
	}
	owner, err := user.Lookup(s.User)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(owner.Uid)
	if err != nil || uid <= 0 {
		return fmt.Errorf("некорректный UID владельца %s", s.User)
	}
	changeOwner := func() error { return os.Lchown(directory, uid, -1) }
	if s.Enabled && s.DeletedAt == "" {
		return apply(s, changeOwner)
	}
	return changeOwner()
}

func validateSiteChroot(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("небезопасный каталог SFTP %s", path)
	}
	if ownedByRoot, err := rootOwns(path); err != nil {
		return err
	} else if !ownedByRoot {
		return fmt.Errorf("каталог SFTP %s должен принадлежать root", path)
	}
	return nil
}

func rootOwns(path string) (bool, error) {
	output, err := command("stat", []string{"-c", "%u", "--", path}, nil)
	return strings.TrimSpace(string(output)) == "0", err
}

type configFile struct {
	path, content string
	mode          os.FileMode
}

func changeConfiguration(next []configFile, apply, commit func() error) error {
	previous := make([]configFile, 0, len(next))
	for _, item := range next {
		original, err := os.ReadFile(item.path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		old := configFile{path: item.path, content: string(original)}
		if err == nil {
			info, err := os.Stat(item.path)
			if err != nil {
				return err
			}
			old.mode = info.Mode().Perm()
		}
		previous = append(previous, old)
	}
	if err := writeConfiguration(next); err != nil {
		if rollback := writeConfiguration(previous); rollback != nil {
			return fmt.Errorf("%w; возврат конфигурации: %v", err, rollback)
		}
		return err
	}
	err := apply()
	if err == nil && commit != nil {
		err = commit()
	}
	if err != nil {
		if rollback := writeConfiguration(previous); rollback != nil {
			return fmt.Errorf("%w; возврат конфигурации: %v", err, rollback)
		}
		if rollback := apply(); rollback != nil {
			return fmt.Errorf("%w; перезагрузка после возврата: %v", err, rollback)
		}
		return err
	}
	return nil
}

func writeConfiguration(files []configFile) error {
	var first error
	for _, file := range files {
		var err error
		if file.mode == 0 {
			err = os.Remove(file.path)
			if os.IsNotExist(err) {
				err = nil
			}
		} else {
			err = atomicWrite(file.path, []byte(file.content), file.mode)
		}
		if first == nil && err != nil {
			first = err
		}
	}
	return first
}

func applySite(s site, commit func() error) error {
	if s.DeletedAt != "" {
		s.Enabled = false
	}
	mixed := mixedWebServers()
	if s.Enabled && s.Engine() == "nginx" && !mixed {
		return fmt.Errorf("для сайта %s требуется установка Webpanel с Nginx", s.Domain)
	}
	cert := readCertificate(s.tlsPath("fullchain.pem"))
	files := siteWebConfigs(s, certificateNames(cert, names(s)), mixed, mixed && nginxHTTP2())
	for _, version := range []string{"7.4", "8.5"} {
		pool := configFile{"/etc/php/" + version + "/fpm/pool.d/50-webpanel-" + s.ID + ".conf", "", 0}
		if s.Enabled && s.PHP == version {
			pool.content, pool.mode = fpmConfig(s), 0644
		}
		files = append(files, pool)
	}
	checks := [][]string{{"php-fpm7.4", "-t"}, {"php-fpm8.5", "-t"}, {"apache2ctl", "configtest"}}
	if mixed {
		checks = append(checks, []string{"nginx", "-t"})
	}
	for _, version := range []string{"7.4", "8.5"} {
		checks = append(checks, []string{"systemctl", "reload", "php" + version + "-fpm"})
	}
	checks = append(checks, []string{"systemctl", "reload", "apache2"})
	if mixed {
		checks = append(checks, []string{"systemctl", "reload", "nginx"})
	}
	return changeConfiguration(files, func() error {
		for _, args := range checks {
			if _, err := command(args[0], args[1:], nil); err != nil {
				return err
			}
		}
		return nil
	}, commit)
}

func saveSiteConfiguration(s site, commit func() error) error {
	return withPendingSiteConfiguration(s.ID, func() error { return applySite(s, commit) })
}

func withPendingSiteConfiguration(id string, apply func() error) error {
	marker := filepath.Join(dataDir, "pending-site")
	if err := atomicWrite(marker, []byte(id), 0600); err != nil {
		return err
	}
	if err := apply(); err != nil {
		return err
	}
	// If removal is interrupted, recovery reapplies the committed SQLite state.
	_ = os.Remove(marker)
	return nil
}

func recoverSiteConfiguration(sites []site) error {
	marker := filepath.Join(dataDir, "pending-site")
	data, err := os.ReadFile(marker)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	id := string(data)
	if !siteIDPattern.MatchString(id) {
		return fmt.Errorf("повреждена запись о незавершённой настройке сайта")
	}
	restore := site{ID: id}
	for _, s := range sites {
		if s.ID == id {
			restore = s
			break
		}
	}
	if err := applySite(restore, func() error { return applySiteCron(restore) }); err != nil {
		return fmt.Errorf("не удалось восстановить настройки сайта %s: %w", id, err)
	}
	return os.Remove(marker)
}

func applySiteCron(s site) error {
	if s.DeletedAt != "" {
		s.Enabled = false
		s.Cron = nil
	}
	return installCron(s)
}

func saveSiteStateWithCron(s, previous site, commit func() error) error {
	return saveSiteConfiguration(s, func() error {
		if err := applySiteCron(s); err != nil {
			return errors.Join(err, applySiteCron(previous))
		}
		if err := commit(); err != nil {
			return errors.Join(err, applySiteCron(previous))
		}
		return nil
	})
}

func apacheModuleEnabled(name string) bool {
	_, err := os.Stat(filepath.Join("/etc/apache2/mods-enabled", name+".load"))
	return err == nil
}

func keyPath(login string) string { return filepath.Join(settings, "keys", login) }

func installKey(login, key string) error {
	path := keyPath(login)
	if key == "" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	file, err := os.CreateTemp(dataDir, "key-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := io.WriteString(file, key+"\n")
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	if _, err := command("ssh-keygen", []string{"-l", "-f", file.Name()}, nil); err != nil {
		return fmt.Errorf("OpenSSH не распознал ключ: %w", err)
	}
	return atomicWrite(path, []byte(key+"\n"), 0644)
}

func installCron(s site) error {
	cronFile := configFile{"/etc/cron.d/webpanel-" + s.ID, "", 0}
	jobsFile := filepath.Join(settings, "jobs", s.ID)
	if len(s.Cron) == 0 {
		return writeConfiguration([]configFile{cronFile, {path: jobsFile}})
	}
	var jobs, crontab strings.Builder
	fmt.Fprintf(&jobs, "#!/bin/sh\ncd '%s' || exit 1\ncase \"$1\" in\n", sitePath(s))
	fmt.Fprintf(&crontab, "SHELL=/bin/sh\nHOME=%s\nWEBPANEL_PHP=/usr/bin/php%s\n", sitePath(s), s.PHP)
	jobCases := map[string]bool{}
	for _, job := range s.Cron {
		if job.Disabled {
			continue
		}
		id := fmt.Sprintf("%x", sha256.Sum256([]byte(job.Schedule+"\x00"+job.Command)))
		if !jobCases[id] {
			fmt.Fprintf(&jobs, "%s) exec /bin/sh -c '%s' ;;\n", id, strings.ReplaceAll(job.Command, "'", "'\"'\"'"))
			jobCases[id] = true
		}
		if s.Enabled {
			fmt.Fprintf(&crontab, "%s %s /bin/sh %s %s\n", job.Schedule, s.Owner(), jobsFile, id)
		}
	}
	jobs.WriteString("esac\n")
	if s.Enabled {
		cronFile.content, cronFile.mode = crontab.String(), 0644
	}
	group, err := user.LookupGroup(s.Owner())
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return err
	}
	if err := atomicWriteGroup(jobsFile, []byte(jobs.String()), 0640, gid); err != nil {
		return err
	}
	return writeConfiguration([]configFile{cronFile})
}
