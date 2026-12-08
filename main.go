package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed ui/*
var frontend embed.FS

const sessionCookie = "__Host-webpanel"
const panelCSP = "default-src 'none'; style-src 'self'; script-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

type panel struct {
	domain     string
	ipEndpoint string
	password   []byte
	secret     string
	rpc        *http.Client
	phpMyAdmin http.Handler
	forms      *template.Template
	mu         sync.Mutex
	window     time.Time
	failures   int
}

type page struct {
	snapshot
	DatabasePage    bool
	ServerStatsPage bool
	DatabaseQuery   string
	DatabaseCount   int
	Databases       []databaseEntry
	Domain, Token   string
	LogsSite        string
	SubdomainsSite  string
	SelectedSite    string
	SiteSection     string
	SiteQuery       string
	VisibleSites    []site
	Logs            siteLogs
	WebConfig       webConfigView
	WebHeaderNames  string
	LoggedIn        bool
	PHPMyAdmin      bool
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("использование: webpanel serve | worker | init | password | check-domain")
	}
	var err error
	switch os.Args[1] {
	case "init":
		password, initErr := initStorage()
		if initErr != nil {
			log.Fatal(initErr)
		}
		fmt.Println(password)
	case "password":
		password := token(24)
		if err := writePassword(password); err != nil {
			log.Fatal(err)
		}
		fmt.Println(password)
	case "check-domain":
		input, readErr := io.ReadAll(io.LimitReader(os.Stdin, 254))
		if readErr != nil {
			log.Fatal(readErr)
		}
		value, validateErr := domain(string(input))
		if validateErr != nil {
			log.Fatal(validateErr)
		}
		fmt.Println(value)
	case "worker":
		w := worker{db: storage{filepath.Join(dataDir, "state.db")}, panelDomain: readSetting("domain"), email: readSetting("email"), addresses: readSetting("addresses")}
		err = w.serve()
	case "serve":
		p := newPanel(readSetting("domain"), readSetting("password.sha256"), unixClient())
		if ip := readPanelIP(); ip != "" {
			p.ipEndpoint = net.JoinHostPort(ip, "8888")
			if p.domain == ip {
				p.domain = ""
			}
		}
		key, readErr := os.ReadFile(filepath.Join(settings, "phpmyadmin-proxy.key"))
		if readErr == nil {
			p.phpMyAdmin = phpMyAdminProxy(strings.TrimSpace(string(key)))
		} else if !os.IsNotExist(readErr) {
			log.Fatal(readErr)
		}
		err = (&http.Server{Addr: "127.0.0.1:9871", Handler: http.HandlerFunc(p.request), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 22 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}).ListenAndServe()
	default:
		err = fmt.Errorf("неизвестная команда")
	}
	if err != nil {
		log.Fatal(err)
	}
}

func writePassword(password string) error {
	digest := sha256.Sum256([]byte(password))
	path := filepath.Join(settings, "password.sha256")
	group, err := user.LookupGroup("webpanel")
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return err
	}
	return atomicWriteGroup(path, []byte(hex.EncodeToString(digest[:])+"\n"), 0640, gid)
}

func newPanel(host, digest string, rpc *http.Client) *panel {
	password, err := hex.DecodeString(digest)
	if err != nil || len(password) != sha256.Size {
		panic("некорректный файл пароля")
	}
	forms := template.Must(template.New("panel.html").Funcs(template.FuncMap{"join": strings.Join, "isSubdomain": isSubdomain}).ParseFS(frontend, "ui/*.html"))
	return &panel{domain: host, password: password, secret: token(32), rpc: rpc, forms: forms}
}

func unixClient() *http.Client {
	return &http.Client{Timeout: 14 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", rpcSocket)
		},
	}}
}

func (p *panel) mac(value string) string {
	hash := hmac.New(sha256.New, []byte(p.secret))
	_, _ = io.WriteString(hash, value)
	return hex.EncodeToString(hash.Sum(nil))
}

func (p *panel) session(r *http.Request) string {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return ""
	}
	value, sig, ok := strings.Cut(cookie.Value, ".")
	if !ok || !hmac.Equal([]byte(sig), []byte(p.mac(value))) {
		return ""
	}
	_, expires, ok := strings.Cut(value, "-")
	seconds, err := strconv.ParseInt(expires, 10, 64)
	if !ok || err != nil || time.Now().Unix() >= seconds {
		return ""
	}
	return value
}

func phpMyAdminProxy(key string) http.Handler {
	return &httputil.ReverseProxy{Rewrite: func(request *httputil.ProxyRequest) {
		request.SetURL(&url.URL{Scheme: "http", Host: "127.0.0.1:9872"})
		request.Out.Host = request.In.Host
		request.Out.Header.Set("X-Webpanel-Backend", key)
		request.Out.Header.Del("Cookie")
		for _, cookie := range request.In.Cookies() {
			if cookie.Name != sessionCookie {
				request.Out.AddCookie(cookie)
			}
		}
	}}
}

func (p *panel) checkPassword(value string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Since(p.window) >= time.Minute {
		p.window, p.failures = time.Now(), 0
	}
	if p.failures >= 6 {
		return false
	}
	digest := sha256.Sum256([]byte(value))
	if subtle.ConstantTimeCompare(digest[:], p.password) == 1 {
		p.failures = 0
		return true
	}
	p.failures++
	return false
}

func (p *panel) request(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", panelCSP)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
	if r.Host == "" || (r.Host != p.domain && r.Host != p.ipEndpoint) {
		http.Error(w, "Неверный адрес панели", http.StatusMisdirectedRequest)
		return
	}
	if r.Method == "POST" {
		origin := r.Header.Get("Origin")
		// A browser may omit or redact Origin for a form submission.
		sameOriginForm := (origin == "" || origin == "null") && r.Header.Get("Sec-Fetch-Site") == "same-origin"
		if origin != "https://"+r.Host && !sameOriginForm {
			http.Error(w, "Запрос с постороннего источника", 403)
			return
		}
	}
	if r.URL.Path == "/files" {
		p.files(w, r)
		return
	}
	if p.phpMyAdmin != nil && (r.URL.Path == "/phpmyadmin" || strings.HasPrefix(r.URL.Path, "/phpmyadmin/")) {
		if p.session(r) == "" {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if r.URL.Path == "/phpmyadmin" {
			target := *r.URL
			target.Path, target.RawPath = "/phpmyadmin/", ""
			http.Redirect(w, r, target.String(), http.StatusTemporaryRedirect)
			return
		}
		w.Header().Del("Content-Security-Policy")
		p.phpMyAdmin.ServeHTTP(w, r)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/panel.css" {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		css, _ := frontend.ReadFile("ui/panel.css")
		_, _ = w.Write(css)
		return
	}
	if r.Method == "GET" && (r.URL.Path == "/database.js" || r.URL.Path == "/site-config.js" || r.URL.Path == "/server-stats.js") {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		js, _ := frontend.ReadFile("ui" + r.URL.Path)
		_, _ = w.Write(js)
		return
	}
	if r.Method == "GET" || r.Method == "HEAD" {
		var contentType string
		switch r.URL.Path {
		case "/favicon.svg":
			contentType = "image/svg+xml"
		case "/roboto.ttf":
			contentType = "font/ttf"
		}
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
			http.ServeFileFS(w, r, frontend, "ui"+r.URL.Path)
			return
		}
	}
	if r.Method == "POST" {
		r.Body = http.MaxBytesReader(w, r.Body, 24576)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Некорректная форма", 400)
			return
		}
	}
	session := p.session(r)
	view := page{Domain: r.Host, LoggedIn: session != "", PHPMyAdmin: p.phpMyAdmin != nil}
	if session != "" {
		view.Token = p.mac("csrf-" + session)
	}
	switch r.Method + " " + r.URL.Path {
	case "POST /login":
		if !p.checkPassword(r.PostForm.Get("password")) {
			view.Error = "Проверьте пароль. После нескольких попыток доступ возобновится через минуту."
			p.render(w, view, 401)
			return
		}
		value := fmt.Sprintf("%s-%d", token(24), time.Now().Add(12*time.Hour).Unix())
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: value + "." + p.mac(value), Path: "/", MaxAge: 43200, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/", http.StatusSeeOther)
	case "POST /logout", "POST /action":
		if session == "" || !hmac.Equal([]byte(view.Token), []byte(r.PostForm.Get("csrf"))) {
			http.Error(w, "Сессия истекла. Войдите снова.", 403)
			return
		}
		if r.URL.Path == "/logout" {
			http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if op := r.PostForm.Get("op"); op == "site-web-config" || op == "site-web-config-preview" {
			p.webConfigAction(w, r)
			return
		}
		p.action(w, r, view)
	case "GET /":
		if view.LoggedIn {
			p.load(r.Context(), &view)
			if r.Host == p.ipEndpoint {
				view.PanelExpiry = view.IPExpiry
			}
			p.navigate(r, &view)
			if view.SiteSection == "web-config" {
				w.Header().Set("Content-Security-Policy", panelCSP+"; connect-src 'self'")
			}
			if view.Busy != "" && view.SiteSection != "web-config" {
				w.Header().Set("Refresh", "3")
			}
		}
		p.render(w, view, 200)
	case "GET /site-web-config-data", "GET /site-web-config-result":
		if session == "" {
			http.Error(w, "Сессия истекла. Войдите снова.", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/site-web-config-result" {
			p.serveWebConfigResult(w, r)
			return
		}
		id := r.URL.Query().Get("site")
		if !siteIDPattern.MatchString(id) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p.loadSiteWebConfig(r.Context(), id))
	case "GET /server-stats":
		if session == "" {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		view.ServerStatsPage = true
		w.Header().Set("Content-Security-Policy", panelCSP+"; connect-src 'self'")
		p.render(w, view, http.StatusOK)
	case "GET /server-stats/data":
		if session == "" {
			http.Error(w, "Сессия истекла. Войдите снова.", http.StatusUnauthorized)
			return
		}
		p.serveServerStats(w, r)
	case "GET /databases", "GET /database-dump":
		if session == "" {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if r.URL.Path == "/database-dump" {
			p.downloadDatabaseDump(w, r)
			return
		}
		p.loadDatabases(r.Context(), &view, r.URL.Query().Get("q"))
		if view.Busy != "" {
			w.Header().Set("Refresh", "3")
		}
		p.render(w, view, http.StatusOK)
	default:
		http.NotFound(w, r)
	}
}

func (p *panel) navigate(r *http.Request, view *page) {
	query := r.URL.Query()
	if value := strings.TrimSpace(query.Get("q")); len(value) <= 253 {
		view.SiteQuery = value
	}
	id, section := query.Get("site"), query.Get("section")
	if value := query.Get("subdomains"); siteIDPattern.MatchString(value) {
		id, section = value, "subdomains"
	}
	if value := query.Get("logs"); siteIDPattern.MatchString(value) {
		id, section = value, "logs"
	}
	needle := strings.ToLower(view.SiteQuery)
	for _, s := range view.Sites {
		if needle == "" || strings.Contains(strings.ToLower(strings.Join(names(s), " ")), needle) {
			view.VisibleSites = append(view.VisibleSites, s)
		}
		if id != s.ID {
			continue
		}
		view.SelectedSite, view.SiteSection = id, section
		switch section {
		case "logs":
			view.LogsSite, view.Logs = id, p.loadLogs(r.Context(), id)
		case "subdomains":
			view.SubdomainsSite = id
		case "web-config":
			view.WebConfig = p.loadSiteWebConfig(r.Context(), id)
			view.WebHeaderNames = strings.Join(webHeaderNames, ", ")
		}
	}
	if id != "" && view.SelectedSite == "" && view.Error == "" {
		view.Error = "Сайт не найден"
	}
}

func (p *panel) loadLogs(ctx context.Context, id string) siteLogs {
	const unavailable = "Не удалось получить журналы сайта"
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://worker/logs?site="+id, nil)
	res, err := p.rpc.Do(req)
	if err != nil {
		return siteLogs{Message: unavailable}
	}
	defer res.Body.Close()
	var logs siteLogs
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&logs) != nil {
		return siteLogs{Message: unavailable}
	}
	return logs
}

func (p *panel) load(ctx context.Context, view *page) {
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://worker/", nil)
	res, err := p.rpc.Do(req)
	if err != nil {
		view.Error = "Системный сервис панели недоступен"
		return
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&view.snapshot) != nil {
		view.Error = "Не удалось получить состояние панели"
	}
}

func (p *panel) action(w http.ResponseWriter, r *http.Request, view page) {
	f := r.PostForm
	index, _ := strconv.Atoi(f.Get("index"))
	keep, _ := strconv.Atoi(f.Get("keep"))
	a := action{Name: f.Get("op"), ID: f.Get("site"), Domain: f.Get("domain"), PHP: f.Get("php"), Root: f.Get("root"), Aliases: f.Get("aliases"), Enabled: f.Get("enabled") == "on", Front: f.Get("front") == "on", Key: f.Get("key"), Schedule: f.Get("schedule"), Command: f.Get("command"), Index: index, BackupTime: f.Get("backup-time"), Keep: keep, Archive: f.Get("archive")}
	a.SubdomainRoot = f.Get("subdomain-root")
	a.Owner, a.NewOwner = f.Get("owner"), f.Get("new-owner")
	a.WebServer = f.Get("web-server")
	if a.Name == "database" || a.Name == "database-password" {
		a.DBName, a.DBUser = f.Get("db-name"), f.Get("db-user")
		a.NewDBUser, a.DBPassword = f.Get("new-db-user"), f.Get("db-password")
	}
	if a.Name == "database-dump" {
		a.DBName = f.Get("db-name")
	}
	if a.Name == "database-remote-user" {
		a.DBName, a.NewDBUser = f.Get("db-name"), f.Get("new-db-user")
		a.DBPassword = f.Get("db-password")
	}
	if a.Name == "git-deploy" {
		a.GitRepository, a.GitRef = f.Get("git-repository"), f.Get("git-ref")
	}
	if a.Name == "service" {
		a.ServiceUnit, a.ServiceOperation = f.Get("service-unit"), f.Get("service-operation")
		a.ServiceConfirmed = f.Get("service-confirmed") == "on"
	}
	if a.Name == "delete-site" {
		a.DeleteConfirmation = f.Get("delete-confirmation")
	}
	if a.Name == "https-save" {
		a.HTTPSCertificate = f.Get("https-certificate")
		a.HTTPS = httpsSettings{Redirect: f.Get("https-redirect") == "on", HSTS: f.Get("hsts") == "on", HTTP2: f.Get("http2") == "on"}
	}
	if a.Name == "cert" {
		a.CertificateMode = f.Get("certificate-mode")
	}
	data, _ := json.Marshal(a)
	req, _ := http.NewRequestWithContext(r.Context(), "POST", "http://worker/", bytes.NewReader(data))
	res, err := p.rpc.Do(req)
	if err == nil {
		defer res.Body.Close()
		if res.StatusCode == http.StatusAccepted {
			target := "/"
			if a.Name == "delete-site" || a.Name == "restore-site" {
				target = "/#sites"
			} else if a.Name == "database-dump" || a.Name == "database-remote-user" {
				target = databaseListURL(f.Get("q"))
			} else if a.Name == "key" && siteUserPattern.MatchString(a.Owner) {
				target = "/#sftp-user-" + a.Owner
			} else if strings.HasPrefix(a.Name, "subdomain-") && siteIDPattern.MatchString(a.ID) {
				target = "/?subdomains=" + a.ID + "#subdomains-" + a.ID
			} else if siteIDPattern.MatchString(a.ID) {
				target = "/?site=" + a.ID + "&section=" + siteActionSection(a.Name)
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
	}
	if a.Name == "database-dump" || a.Name == "database-remote-user" {
		p.loadDatabases(r.Context(), &view, f.Get("q"))
	} else {
		p.load(r.Context(), &view)
	}
	view.VisibleSites = view.Sites
	for _, s := range view.Sites {
		if s.ID == a.ID {
			view.SelectedSite, view.SiteSection = s.ID, siteActionSection(a.Name)
			if strings.HasPrefix(a.Name, "subdomain-") {
				view.SubdomainsSite = s.ID
			}
			break
		}
	}
	if err != nil {
		view.Error = "Системный сервис панели недоступен"
	} else {
		message, _ := io.ReadAll(io.LimitReader(res.Body, 1500))
		view.Error = strings.TrimSpace(string(message))
	}
	p.render(w, view, 409)
}

func siteActionSection(operation string) string {
	switch operation {
	case "https-save", "cert", "cert-self-signed":
		return "https"
	case "delete-site":
		return "delete"
	case "git-deploy":
		return "git"
	case "cron-save", "cron-delete":
		return "cron"
	case "database", "database-password", "backup-settings", "backup", "restore":
		return "database"
	default:
		return "settings"
	}
}

func (p *panel) render(w http.ResponseWriter, view page, status int) {
	var out bytes.Buffer
	if err := p.forms.Execute(&out, view); err != nil {
		log.Print(err)
		http.Error(w, "Ошибка шаблона панели", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = out.WriteTo(w)
}
