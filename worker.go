package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type worker struct {
	db                            storage
	panelDomain, email, addresses string
	mu                            sync.Mutex
	busy, notice, failure         string
	webConfigJobs                 map[string]webConfigJob
	latestStats                   atomic.Pointer[serverSample]
}

func token(size int) string {
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		panic(err)
	}
	return hex.EncodeToString(data)
}

func (w *worker) serve() error {
	if sites, err := w.db.load(); err == nil {
		if err := recoverSiteConfiguration(sites); err != nil {
			w.failure = err.Error()
			log.Print(err)
		}
		for _, s := range sites {
			if err := migrateSiteDirectory(webRoot, s, applySite); err != nil {
				log.Printf("Не удалось сменить владельца каталога сайта %s: %v", s.Domain, err)
			}
		}
	} else {
		return err
	}
	if err := os.Remove(rpcSocket); err != nil && !os.IsNotExist(err) {
		return err
	}
	listener, err := net.Listen("unix", rpcSocket)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := os.Chmod(rpcSocket, 0660); err != nil {
		return err
	}
	go w.schedule()
	go w.collectServerStats()
	return (&http.Server{Handler: http.HandlerFunc(w.request), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 20 * time.Second}).Serve(listener)
}

func (w *worker) request(res http.ResponseWriter, req *http.Request) {
	res.Header().Set("Content-Type", "application/json")
	if req.URL.Path == "/files" {
		w.files(res, req)
		return
	}
	if req.Method == http.MethodGet && req.URL.Path == "/logs" {
		w.logs(res, req)
		return
	}
	if req.Method == http.MethodGet && req.URL.Path == "/site-web-config" {
		w.siteWebConfig(res, req)
		return
	}
	if req.Method == http.MethodGet && req.URL.Path == "/site-web-config-result" {
		w.webConfigResult(res, req)
		return
	}
	if req.Method == http.MethodGet && req.URL.Path == "/databases" {
		w.databaseCatalog(res, req)
		return
	}
	if req.Method == http.MethodGet && req.URL.Path == "/server-stats" {
		w.serverStats(res, req)
		return
	}
	if req.Method == http.MethodGet && req.URL.Path == "/database-dump" {
		serveDatabaseDump(res, req, filepath.Join(dataDir, "database-dumps"))
		return
	}
	if req.Method == http.MethodGet && req.URL.Path == "/" {
		sites, err := w.db.load()
		if err != nil {
			http.Error(res, "Хранилище панели недоступно", 503)
			log.Print(err)
			return
		}
		w.mu.Lock()
		view := snapshot{Busy: w.busy, Notice: w.notice, Error: w.failure, Addresses: w.addresses}
		w.mu.Unlock()
		view.Metrics, view.Certificates, view.PanelExpiry = w.latestStats.Load().summary(), make(map[string]string), expiry(certificate("webpanel"))
		view.HTTPSNames = make(map[string]bool)
		view.WildcardCertificates = make(map[string]bool)
		view.NginxAvailable = mixedWebServers()
		view.HTTPSHeaders, view.HTTP2Available = siteHTTPSCapabilities(view.NginxAvailable)
		if ip := readPanelIP(); ip != "" {
			view.IPExpiry = expiry(readCertificate(filepath.Join(settings, "ip-tls", ip, "cert.pem")))
		}
		view.Services = serviceStatuses()
		view.SFTPAccounts = sftpAccounts(sites)
		view.DatabaseUsers = databaseUsers(sites)
		for _, s := range sites {
			if s.DeletedAt != "" {
				view.ArchivedSites = append(view.ArchivedSites, archivedSite{s.ID, s.Domain, s.DeletedAt})
				continue
			}
			s.Password, s.BackupHashes, s.WebRules = "", nil, nil
			view.Sites = append(view.Sites, s)
			cert := certificate(s.ID)
			if cert != nil && slices.Contains(cert.DNSNames, "*."+s.Domain) {
				view.WildcardCertificates[s.ID] = true
			}
			if !s.HTTPSSettings().Enabled {
				view.Certificates[s.ID] = "Отключён"
				continue
			}
			if s.HTTPSSettings().SelfSigned {
				cert = readCertificate(s.tlsPath("fullchain.pem"))
			}
			view.Certificates[s.ID] = expiry(cert)
			if cert != nil && cert.VerifyHostname(s.Domain) != nil {
				view.Certificates[s.ID] = "Ожидает выпуска для домена"
			}
			if s.Enabled && cert != nil && time.Now().Before(cert.NotAfter) {
				for _, name := range certificateNames(cert, names(s)) {
					view.HTTPSNames[name] = true
				}
			}
		}
		_ = json.NewEncoder(res).Encode(view)
		return
	}
	if req.Method != http.MethodPost || req.URL.Path != "/" {
		http.NotFound(res, req)
		return
	}
	defer req.Body.Close()
	var a action
	decoder := json.NewDecoder(http.MaxBytesReader(res, req.Body, 24000))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&a); err != nil {
		http.Error(res, "Некорректный запрос", 400)
		return
	}
	if a.Name == "site-web-config" && !webConfigJobPattern.MatchString(a.WebConfigJob) {
		http.Error(res, "Некорректный идентификатор операции", 400)
		return
	}
	if !w.start(a) {
		http.Error(res, "Дождитесь завершения текущей операции", 409)
		return
	}
	res.WriteHeader(http.StatusAccepted)
}

func sftpAccounts(sites []site) []sftpAccount {
	starts := make(map[string]string)
	for _, s := range sites {
		login := s.Owner()
		if !siteUserPattern.MatchString(login) {
			continue
		}
		if s.User == "" {
			starts[login] = "/www"
		} else if starts[login] == "" {
			starts[login] = "/"
		}
	}
	accounts := make([]sftpAccount, 0, len(starts))
	for login, start := range starts {
		account := sftpAccount{Login: login, Start: start}
		data, err := os.ReadFile(keyPath(login))
		if err != nil && !os.IsNotExist(err) {
			account.Error = "Не удалось прочитать ключ SFTP"
			log.Print(err)
		}
		account.Key = strings.TrimSpace(string(data))
		accounts = append(accounts, account)
	}
	slices.SortFunc(accounts, func(a, b sftpAccount) int { return strings.Compare(a.Login, b.Login) })
	return accounts
}

func (w *worker) start(a action) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.busy != "" {
		return false
	}
	w.busy, w.notice, w.failure = "Выполняется операция", "", ""
	if a.Name == "site-web-config" {
		w.rememberWebConfigJob(a.WebConfigJob)
	}
	go func() {
		notice, err := w.apply(a)
		w.mu.Lock()
		defer w.mu.Unlock()
		w.busy = ""
		if err != nil {
			log.Printf("%s %s: %s", a.Name, a.ID, err)
		}
		if a.Name == "site-web-config" {
			job := w.webConfigJobs[a.WebConfigJob]
			job.Done, job.Notice = true, notice
			if err != nil {
				job.Error = err.Error()
			}
			w.webConfigJobs[a.WebConfigJob] = job
		} else if err != nil {
			w.failure = err.Error()
		} else {
			w.notice = notice
		}
	}()
	return true
}

func (w *worker) apply(a action) (string, error) {
	if a.Name == "service" {
		return manageService(a.ServiceUnit, a.ServiceOperation, a.ServiceConfirmed)
	}
	if a.Name == "database-dump" {
		return createDatabaseDump(a.DBName)
	}
	if a.Name == "database-remote-user" {
		return createRemoteDatabaseUser(a, mysqlOutput)
	}
	sites, err := w.db.load()
	if err != nil {
		return "", err
	}
	if err := recoverSiteConfiguration(sites); err != nil {
		return "", err
	}
	if a.Name == "key" {
		if !hasSiteOwner(sites, a.Owner) {
			return "", fmt.Errorf("пользователь Webpanel не найден")
		}
		key, err := validateKey(a.Key)
		if err != nil {
			return "", err
		}
		return "Доступ SFTP обновлён", installKey(a.Owner, key)
	}
	if a.Name == "subdomain-create" {
		i := slices.IndexFunc(sites, func(s site) bool { return s.ID == a.ID && s.DeletedAt == "" })
		if i < 0 {
			return "", fmt.Errorf("сайт не найден")
		}
		parent := sites[i]
		name, err := subdomain(parent.Domain, a.Domain)
		if err != nil {
			return "", err
		}
		a.Name, a.Domain, a.PHP, a.Enabled = "create", name, parent.PHP, true
		if a.WebServer == "" {
			a.WebServer = parent.Engine()
		}
		a.Root, a.Aliases, a.Front = "", "", false
	}
	if a.Name == "create" {
		if err := validateWebServer(a.WebServer); err != nil {
			return "", err
		}
		login, newUser, err := siteOwner(a, sites)
		if err != nil {
			return "", err
		}
		s := site{ID: "wp" + token(6), User: login, Keep: 14, BackupTime: "03:00"}
		if err := configure(&s, a, sites, w.panelDomain); err != nil {
			return "", err
		}
		sites = append(sites, s)
		return "Сайт создан", provisionSite(s, newUser, func() error {
			return saveSiteConfiguration(s, func() error { return w.db.save(sites) })
		})
	}
	for i, s := range sites {
		if s.ID == a.ID && (s.DeletedAt == "" || a.Name == "restore-site") {
			return w.update(a, sites, i)
		}
	}
	return "", fmt.Errorf("сайт не найден")
}

func (w *worker) update(a action, sites []site, i int) (string, error) {
	prev := sites[i]
	s := &sites[i]
	save := func() error { return w.db.save(sites) }
	switch a.Name {
	case "site-web-config":
		return saveSiteWebRules(s, a, save)
	case "delete-site":
		confirmation, err := domain(a.DeleteConfirmation)
		if err != nil || confirmation != s.Domain {
			return "", fmt.Errorf("для удаления введите домен %s", s.Domain)
		}
		s.Enabled = false
		s.DeletedAt = time.Now().Format(time.RFC3339)
		if err := saveSiteStateWithCron(*s, prev, save); err != nil {
			return "", err
		}
		return s.Domain + " · сайт перенесён в архив", nil
	case "restore-site":
		if s.DeletedAt == "" {
			return "", fmt.Errorf("этот сайт уже доступен в списке")
		}
		fields := action{Domain: s.Domain, PHP: s.PHP, Root: s.Root, Aliases: strings.Join(s.Aliases, ","), Front: s.Front}
		if err := configure(s, fields, sites, w.panelDomain); err != nil {
			return "", err
		}
		s.DeletedAt = ""
		if err := saveSiteStateWithCron(*s, prev, save); err != nil {
			return "", err
		}
		return s.Domain + " · сайт восстановлен. Включите его в настройках.", nil
	case "https-save":
		options := a.HTTPS
		switch a.HTTPSCertificate {
		case "off":
			options = httpsSettings{}
		case "letsencrypt", "self-signed":
			options.Enabled = true
			options.SelfSigned = a.HTTPSCertificate == "self-signed"
			if options.SelfSigned && s.SelfSigned == "" {
				return "", fmt.Errorf("сначала создайте самоподписанный сертификат")
			}
			hsts, http2 := siteHTTPSCapabilities(mixedWebServers())
			if options.HSTS && !hsts {
				return "", fmt.Errorf("для HSTS включите модуль headers в Apache")
			}
			if options.HTTP2 && !http2 {
				return "", fmt.Errorf("индивидуальная настройка HTTP/2 недоступна в текущей конфигурации веб-сервера")
			}
		default:
			return "", fmt.Errorf("выберите сертификат или отключите HTTPS")
		}
		s.HTTPS = &options
		return "Настройки HTTPS сохранены", saveSiteConfiguration(*s, save)
	case "edit":
		if err := validateWebServer(a.WebServer); err != nil {
			return "", err
		}
		if err := configure(s, a, sites, w.panelDomain); err != nil {
			return "", err
		}
		return "Настройки сайта сохранены", saveSiteConfiguration(*s, func() error {
			if err := installCron(*s); err != nil {
				_ = installCron(prev)
				return err
			}
			if err := save(); err != nil {
				_ = installCron(prev)
				return err
			}
			return nil
		})
	case "subdomain-link", "subdomain-edit", "subdomain-unlink":
		name, err := subdomain(s.Domain, a.Domain)
		if err != nil {
			return "", err
		}
		aliases := slices.Clone(s.Aliases)
		index := slices.Index(aliases, name)
		if a.Name == "subdomain-link" {
			aliases = append(aliases, name)
		} else {
			if index < 0 {
				return "", fmt.Errorf("этот поддомен не привязан к сайту")
			}
			if a.Name == "subdomain-unlink" {
				aliases = slices.Delete(aliases, index, index+1)
			}
		}
		settings := action{Domain: s.Domain, PHP: s.PHP, Root: s.Root, Aliases: strings.Join(aliases, ","), Enabled: s.Enabled, Front: s.Front}
		if err := configure(s, settings, sites, w.panelDomain); err != nil {
			return "", err
		}
		if a.Name != "subdomain-unlink" {
			root := strings.TrimSpace(a.SubdomainRoot)
			if root == "" {
				delete(s.SubdomainRoots, name)
			} else {
				if err := validateSubdomainRoot(subdomainBase(*s), root); err != nil {
					return "", err
				}
				if s.SubdomainRoots == nil {
					s.SubdomainRoots = make(map[string]string)
				}
				s.SubdomainRoots[name] = root
			}
		}
		if err := saveSiteConfiguration(*s, save); err != nil {
			return "", err
		}
		if a.Name == "subdomain-link" {
			return name + " · поддомен привязан", nil
		}
		if a.Name == "subdomain-edit" {
			return name + " · каталог обновлён", nil
		}
		return name + " · поддомен отвязан", nil
	case "cert":
		if !s.Enabled {
			return "", fmt.Errorf("включите сайт перед выпуском сертификата")
		}
		if a.CertificateMode != "" && a.CertificateMode != "ordinary" && a.CertificateMode != "wildcard" {
			return "", fmt.Errorf("выберите обычный или wildcard-сертификат")
		}
		if err := issueCertificate(*s, w.email, a.CertificateMode == "wildcard"); err != nil {
			return "", err
		}
		if s.HTTPSSettings().SelfSigned {
			return "Сертификат Let’s Encrypt готов к выбору в настройках HTTPS", nil
		}
		if !s.HTTPSSettings().Enabled {
			s.HTTPS = &httpsSettings{Enabled: true}
		}
		return "Настройки HTTPS применены", saveSiteConfiguration(*s, save)
	case "cert-self-signed":
		dir := filepath.Join(settings, "site-tls", s.ID)
		generation, err := createSelfSigned(dir, names(*s))
		if err != nil {
			return "", fmt.Errorf("не удалось создать самоподписанный сертификат: %w", err)
		}
		s.SelfSigned = generation
		if s.HTTPSSettings().SelfSigned {
			err = saveSiteConfiguration(*s, save)
		} else {
			err = save()
		}
		if err != nil {
			return "", err
		}
		if prev.SelfSigned != "" {
			if err := os.RemoveAll(filepath.Join(dir, prev.SelfSigned)); err != nil {
				log.Print(err)
			}
		}
		return "Самоподписанный сертификат готов", nil
	case "cron-save", "cron-delete":
		s.Cron = append([]cronJob(nil), s.Cron...)
		if a.Index < -1 || a.Index >= len(s.Cron) || (a.Name == "cron-delete" && a.Index < 0) {
			return "", fmt.Errorf("задание не найдено")
		}
		if a.Name == "cron-delete" {
			s.Cron = append(s.Cron[:a.Index], s.Cron[a.Index+1:]...)
		} else {
			job, err := validateCron(a.Schedule, a.Command)
			if err != nil {
				return "", err
			}
			job.Disabled = !a.Enabled
			if a.Index == -1 {
				if len(s.Cron) >= 50 {
					return "", fmt.Errorf("достигнут предел в 50 заданий")
				}
				s.Cron = append(s.Cron, job)
			} else {
				s.Cron[a.Index] = job
			}
		}
		if err := installCron(*s); err != nil {
			_ = installCron(prev)
			return "", err
		}
		if err := save(); err != nil {
			_ = installCron(prev)
			return "", err
		}
		return "Расписание обновлено", nil
	case "database":
		return provisionDatabase(s, a, sites, save)
	case "database-password":
		return changeDatabasePassword(s, a.DBPassword, sites, save)
	case "git-deploy":
		repository, ref, err := gitSource(a.GitRepository, a.GitRef)
		if err != nil {
			return "", err
		}
		commit, err := deployGit(*s, repository, ref)
		if err != nil {
			return "", err
		}
		s.GitRepository, s.GitRef, s.GitCommit = repository, ref, commit
		if err := save(); err != nil {
			return "", fmt.Errorf("коммит %s развёрнут в www/git, запись в панели: %w", commit, err)
		}
		return "Git · развёрнут коммит " + commit, nil
	case "backup-settings":
		if a.BackupTime != "" && !clockPattern.MatchString(a.BackupTime) {
			return "", fmt.Errorf("укажите время в формате ЧЧ:ММ")
		}
		if a.Keep < 1 || a.Keep > 365 {
			return "", fmt.Errorf("укажите от 1 до 365 копий")
		}
		s.BackupTime, s.Keep = a.BackupTime, a.Keep
		return "Расписание копирования сохранено", save()
	case "backup", "backup-auto":
		if !s.Database {
			return "", fmt.Errorf("сначала создайте базу данных")
		}
		previousFailure := s.BackupError != ""
		s.LastBackup, s.BackupError = time.Now().Format(time.RFC3339), "Операция прервана"
		if err := save(); err != nil {
			return "", err
		}
		backupErr := w.backup(s, save)
		s.BackupError = ""
		if backupErr != nil {
			s.BackupError = backupErr.Error()
		}
		if err := save(); err != nil {
			return "", err
		}
		notifyTelegram(backupNotification(w.panelDomain, s.Domain, previousFailure, backupErr != nil))
		if backupErr != nil {
			return "", backupErr
		}
		return "Копия базы загружена на Google Диск", nil
	case "restore":
		name, err := w.restore(*s, a.Archive)
		if err != nil {
			return "", err
		}
		s.LastRestore = name
		if err := save(); err != nil {
			return "", fmt.Errorf("база %s восстановлена, запись в панели: %w", name, err)
		}
		return "Восстановлена база " + name, nil
	default:
		return "", fmt.Errorf("неизвестная операция")
	}
}

func (w *worker) schedule() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for now := range ticker.C {
		sites, err := w.db.load()
		if err != nil {
			log.Print(err)
			continue
		}
		for _, s := range sites {
			then, _ := time.Parse(time.RFC3339, s.LastBackup)
			if s.DeletedAt == "" && s.Database && s.BackupTime != "" && now.Format("15:04") >= s.BackupTime && then.Local().Format(time.DateOnly) != now.Format(time.DateOnly) {
				w.start(action{Name: "backup-auto", ID: s.ID})
				break
			}
		}
	}
}

func initStorage() (string, error) {
	db := storage{filepath.Join(dataDir, "state.db")}
	_, err := db.sql(`CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK (id=1), json TEXT NOT NULL);
INSERT OR IGNORE INTO state VALUES (1, '[]');`)
	if err != nil {
		return "", err
	}
	if err := os.Chmod(db.path, 0600); err != nil {
		return "", err
	}
	password := token(24)
	return password, writePassword(password)
}

func readSetting(name string) string {
	data, err := os.ReadFile(filepath.Join(settings, name))
	if err != nil {
		log.Fatal(err)
	}
	return strings.TrimSpace(string(data))
}
