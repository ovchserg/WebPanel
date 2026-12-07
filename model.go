package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type site struct {
	ID, Domain, PHP, Root, User, Password string
	DBName, DBUser                        string
	WebServer                             string
	Aliases                               []string
	SubdomainRoots                        map[string]string `json:",omitempty"`
	Enabled, Database, Front              bool
	Cron                                  []cronJob
	BackupTime                            string
	Keep                                  int
	Backups                               []string
	BackupHashes                          map[string]string
	LastBackup, BackupError               string
	LastRestore                           string
	GitRepository, GitRef, GitCommit      string
	DeletedAt                             string
	HTTPS                                 *httpsSettings
	SelfSigned                            string
	WebRules                              map[string]siteWebRules `json:",omitempty"`
}

func (s site) Engine() string {
	if s.WebServer == "nginx" {
		return "nginx"
	}
	return "apache"
}

func (s site) EngineLabel() string {
	if s.Engine() == "nginx" {
		return "Nginx"
	}
	return "Apache"
}

func (s site) Owner() string {
	if s.User != "" {
		return s.User
	}
	return s.ID
}

func (s site) SFTPPath() string {
	if s.User != "" {
		return "/" + s.Domain + "/www"
	}
	return "/www"
}

func (s site) DatabaseName() string {
	if s.DBName != "" {
		return s.DBName
	}
	return s.ID
}

func (s site) DatabaseUser() string {
	if s.DBUser != "" {
		return s.DBUser
	}
	return s.ID
}

type httpsSettings struct {
	Enabled, Redirect, HSTS, HTTP2 bool
	SelfSigned                     bool
}

func (s site) HTTPSSettings() httpsSettings {
	if s.HTTPS != nil {
		return *s.HTTPS
	}
	return httpsSettings{Enabled: true, Redirect: true}
}

type archivedSite struct {
	ID, Domain, DeletedAt string
}

type cronJob struct {
	Schedule, Command string
	Disabled          bool
}

type action struct {
	Name, ID, Domain, PHP, Root, Aliases, Key string
	Owner, NewOwner                           string
	SubdomainRoot                             string
	WebServer                                 string
	DBName, DBUser, NewDBUser, DBPassword     string
	Schedule, Command, BackupTime, Archive    string
	GitRepository, GitRef                     string
	ServiceUnit, ServiceOperation             string
	Index, Keep                               int
	Enabled, Front                            bool
	ServiceConfirmed                          bool
	DeleteConfirmation                        string
	HTTPSCertificate                          string
	CertificateMode                           string `json:",omitempty"`
	HTTPS                                     httpsSettings
	WebRedirects, WebHeaders, WebRevision     string `json:",omitempty"`
	WebConfigJob                              string `json:",omitempty"`
}

type sftpAccount struct {
	Login, Key, Start, Error string
}

type snapshot struct {
	Sites                []site
	ArchivedSites        []archivedSite
	SFTPAccounts         []sftpAccount
	DatabaseUsers        []string
	NginxAvailable       bool
	HTTPSHeaders         bool
	HTTP2Available       bool
	Metrics              []metric
	Services             []serviceStatus
	Certificates         map[string]string
	WildcardCertificates map[string]bool
	HTTPSNames           map[string]bool
	PanelExpiry          string
	IPExpiry             string
	Addresses            string
	Busy, Notice, Error  string
}

type metric struct{ Name, Value string }

var (
	domainPattern    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	directoryPattern = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$`)
	archivePattern   = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\.sql\.gz\.age$`)
	keyPattern       = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/]+={0,2}$`)
	clockPattern     = regexp.MustCompile(`^(0[0-9]|1[0-9]|2[0-3]):[0-5][0-9]$`)
	siteIDPattern    = regexp.MustCompile(`^wp[0-9a-f]{12}$`)
	siteUserPattern  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
)

func domain(value string) (string, error) {
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	labels := strings.Split(value, ".")
	if len(value) > 253 || len(labels) < 2 || !strings.ContainsAny(labels[len(labels)-1], "abcdefghijklmnopqrstuvwxyz") {
		return "", fmt.Errorf("укажите полное доменное имя")
	}
	for _, label := range labels {
		if !domainPattern.MatchString(label) {
			return "", fmt.Errorf("укажите полное доменное имя; для кириллицы используйте Punycode")
		}
	}
	return value, nil
}

func configure(s *site, a action, sites []site, panelDomain string) error {
	primary := s.Domain
	if primary == "" || a.Domain != "" {
		name, err := domain(a.Domain)
		if err != nil {
			return err
		}
		if primary != "" && primary != name {
			return fmt.Errorf("основной домен сайта нельзя изменить")
		}
		primary = name
	}
	if a.PHP != "7.4" && a.PHP != "8.5" {
		return fmt.Errorf("выберите PHP 7.4 или 8.5")
	}
	if a.WebServer != "" && a.WebServer != "apache" && a.WebServer != "nginx" {
		return fmt.Errorf("выберите Apache или Nginx")
	}
	root := strings.TrimSpace(a.Root)
	if len(root) > 160 || (root != "" && !directoryPattern.MatchString(root)) {
		return fmt.Errorf("укажите относительный каталог внутри www")
	}
	aliases := strings.FieldsFunc(a.Aliases, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t' })
	if len(aliases) > 25 {
		return fmt.Errorf("укажите до 25 дополнительных доменов")
	}
	used := map[string]bool{panelDomain: true}
	for _, other := range sites {
		if other.ID == s.ID {
			continue
		}
		if s.User != "" && other.User == s.User && other.Domain == primary && other.DeletedAt != "" {
			return fmt.Errorf("каталог сайта %s уже занят: восстановите сайт из архива или выберите другого пользователя", primary)
		}
		if other.DeletedAt != "" {
			continue
		}
		for _, name := range names(other) {
			used[name] = true
		}
	}
	for i, name := range append([]string{primary}, aliases...) {
		name, err := domain(name)
		if err != nil {
			return err
		}
		if used[name] {
			return fmt.Errorf("домен %s уже используется", name)
		}
		used[name] = true
		if i > 0 {
			aliases[i-1] = name
		}
	}
	s.Domain, s.PHP, s.Root = primary, a.PHP, root
	if a.WebServer != "" {
		s.WebServer = a.WebServer
	}
	s.Aliases, s.Enabled, s.Front = aliases, a.Enabled, a.Front
	if len(s.SubdomainRoots) > 0 {
		roots := make(map[string]string)
		for _, alias := range aliases {
			if root := s.SubdomainRoots[alias]; root != "" {
				roots[alias] = root
			}
		}
		s.SubdomainRoots = roots
	}
	return nil
}

func hasSiteOwner(sites []site, login string) bool {
	if !siteUserPattern.MatchString(login) {
		return false
	}
	for _, s := range sites {
		if s.Owner() == login {
			return true
		}
	}
	return false
}

func siteOwner(a action, sites []site) (login string, create bool, err error) {
	if a.Owner != "" {
		if !hasSiteOwner(sites, a.Owner) {
			return "", false, fmt.Errorf("пользователь Webpanel не найден")
		}
		return a.Owner, false, nil
	}
	login = strings.TrimSpace(a.NewOwner)
	if !siteUserPattern.MatchString(login) {
		return "", false, fmt.Errorf("введите логин от 1 до 32 символов: строчная латинская буква, затем буквы, цифры, дефис или подчёркивание")
	}
	if hasSiteOwner(sites, login) {
		return "", false, fmt.Errorf("пользователь %s уже существует: выберите его из списка", login)
	}
	return login, true, nil
}

func names(s site) []string { return append([]string{s.Domain}, s.Aliases...) }

func isSubdomain(name, parent string) bool {
	return strings.HasSuffix(name, "."+parent)
}

func subdomain(parent, value string) (string, error) {
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if domainPattern.MatchString(value) {
		value += "." + parent
	}
	name, err := domain(value)
	if err != nil || !isSubdomain(name, parent) {
		return "", fmt.Errorf("укажите поддомен %s", parent)
	}
	return name, nil
}

func validateKey(value string) (string, error) {
	if len(value) > 8192 || strings.ContainsAny(value, "\n\r\x00") {
		return "", fmt.Errorf("вставьте один публичный SSH-ключ")
	}
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return "", nil
	}
	if len(fields) < 2 || !keyPattern.MatchString(strings.Join(fields[:2], " ")) {
		return "", fmt.Errorf("вставьте публичный ключ OpenSSH")
	}
	return strings.Join(fields[:2], " "), nil
}

func validateCron(schedule, command string) (cronJob, error) {
	fields := strings.Fields(schedule)
	if strings.ContainsAny(schedule, "\n\r\x00") || len(fields) != 5 {
		return cronJob{}, fmt.Errorf("укажите пять числовых полей cron")
	}
	limits := [][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	for i, field := range fields {
		for _, item := range strings.Split(field, ",") {
			base, step, hasStep := strings.Cut(item, "/")
			if hasStep {
				n, ok := cronNumber(step, 1, limits[i][1])
				if !ok || n < 1 || (base != "*" && !strings.Contains(base, "-")) {
					return cronJob{}, fmt.Errorf("недопустимый шаг cron")
				}
			}
			if base == "*" {
				continue
			}
			first, last, ranged := strings.Cut(base, "-")
			low, ok := cronNumber(first, limits[i][0], limits[i][1])
			if !ok {
				return cronJob{}, fmt.Errorf("поле cron вне допустимого диапазона")
			}
			if ranged {
				if _, ok := cronNumber(last, low, limits[i][1]); !ok {
					return cronJob{}, fmt.Errorf("недопустимый диапазон cron")
				}
			}
		}
	}
	command = strings.TrimSpace(command)
	if command == "" || len(command) > 4096 || strings.ContainsAny(command, "\r\n\x00") {
		return cronJob{}, fmt.Errorf("введите одну строку команды длиной до 4096 байт")
	}
	return cronJob{Schedule: strings.Join(fields, " "), Command: command}, nil
}

func cronNumber(raw string, min, max int) (int, bool) {
	if raw == "" || strings.Trim(raw, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.Atoi(raw)
	return n, err == nil && n >= min && n <= max
}

type storage struct{ path string }

func (db storage) sql(query string) ([]byte, error) {
	return command("sqlite3", []string{"-batch", "-bail", "-noheader", "-cmd", ".timeout 5000", db.path}, strings.NewReader(query))
}

func (db storage) load() ([]site, error) {
	data, err := db.sql("SELECT json FROM state WHERE id=1;")
	if err != nil {
		return nil, err
	}
	var sites []site
	if err := json.Unmarshal(data, &sites); err != nil {
		return nil, err
	}
	return sites, nil
}

func (db storage) save(sites []site) error {
	data, err := json.Marshal(sites)
	if err != nil {
		return err
	}
	_, err = db.sql("INSERT INTO state VALUES(1, CAST(X'" + hex.EncodeToString(data) + "' AS TEXT)) ON CONFLICT(id) DO UPDATE SET json=excluded.json;")
	return err
}
