package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCertificateDomains(t *testing.T) {
	s := site{Domain: "example.com", Aliases: []string{"shop.example.com", "api.shop.example.com", "example.net"}}
	for wildcard, want := range map[bool][]string{
		false: {"example.com", "shop.example.com", "api.shop.example.com", "example.net"},
		true:  {"example.com", "*.example.com", "api.shop.example.com", "example.net"},
	} {
		if got := certificateDomains(s, wildcard); !slices.Equal(got, want) {
			t.Errorf("wildcard=%t: got %v, want %v", wildcard, got, want)
		}
	}
}

func TestSiteValidationAndConfiguration(t *testing.T) {
	a := action{Domain: " EXAMPLE.COM. ", PHP: "7.4", Root: "app/public", Aliases: "www.example.com, shop.example.com", Enabled: true, Front: true}
	s := site{ID: "wp0123456789ab"}
	if err := configure(&s, a, nil, "panel.example.com"); err != nil {
		t.Fatal(err)
	}
	if s.Domain != "example.com" || len(s.Aliases) != 2 || !strings.Contains(apacheConfig(s, names(s)), "FallbackResource /index.php") {
		t.Fatalf("invalid site configuration: %+v", s)
	}
	if config := apacheConfig(s, names(s)); !strings.Contains(config, "<VirtualHost *:443>") || !strings.Contains(config, "webpanel/sites/") && !strings.Contains(config, "webpanel\\sites\\") {
		t.Fatal(config)
	}
	if !strings.Contains(fpmConfig(s), "user = "+s.ID) {
		t.Fatal("missing site pool user")
	}
	for _, invalid := range []action{
		{Domain: "example.com\nInclude x", PHP: "7.4"}, {Domain: "panel.example.com", PHP: "7.4"}, {Domain: "new.example.com", PHP: "7.4", Root: "../etc"},
		{Domain: "new.example.com", PHP: "7.4", Aliases: "www.example.com"}, {Domain: "new.example.com", PHP: "8.3"},
	} {
		candidate := site{ID: "different"}
		if err := configure(&candidate, invalid, []site{s}, "panel.example.com"); err == nil {
			t.Errorf("accepted invalid input: %+v", invalid)
		}
	}
	s.Enabled = false
	if apacheConfig(s, names(s)) != "" {
		t.Fatal("disabled site still has a vhost")
	}
}

func TestSubdomainAndPartialHTTPS(t *testing.T) {
	const parent = "example.test"
	for input, expected := range map[string]string{"shop": "shop.example.test", " API.Example.Test. ": "api.example.test", "api.v2.example.test": "api.v2.example.test"} {
		if got, err := subdomain(parent, input); err != nil || got != expected {
			t.Fatalf("subdomain(%q) = %q, %v", input, got, err)
		}
	}
	for _, input := range []string{"", parent, "notexample.test", "shop.other.test", "foo ..", "-test", "*.example.test"} {
		if _, err := subdomain(parent, input); err == nil {
			t.Fatalf("accepted %q", input)
		}
	}
	s := site{ID: "wp0123456789ab", Domain: parent, Aliases: []string{"www.example.test", "shop.example.test"}, Enabled: true}
	cert := &x509.Certificate{DNSNames: []string{parent, "www.example.test"}}
	config := apacheConfig(s, certificateNames(cert, names(s)))
	hosts := strings.Split(config, "</VirtualHost>")
	if len(hosts) != 4 ||
		!strings.Contains(hosts[0], "https://example.test/") || strings.Contains(hosts[0], "shop.example.test") ||
		!strings.Contains(hosts[1], "<VirtualHost *:443>") || !strings.Contains(hosts[1], "ServerAlias www.example.test") || strings.Contains(hosts[1], "shop.example.test") ||
		!strings.Contains(hosts[2], "<VirtualHost *:80>\nServerName shop.example.test") || strings.Contains(hosts[2], "RedirectMatch 301") {
		t.Fatalf("partial certificate broke host routing:\n%s", config)
	}
}

func TestHTTPSSettingsInApache(t *testing.T) {
	s := site{ID: "wp0123456789ab", Domain: "example.test", Enabled: true}
	if !strings.Contains(apacheConfig(s, names(s)), "RedirectMatch 301") {
		t.Fatal("legacy sites must keep existing redirects")
	}
	s.HTTPS = &httpsSettings{Enabled: true, HSTS: true, HTTP2: true}
	config := apacheConfig(s, names(s))
	if strings.Contains(config, "RedirectMatch 301") || !strings.Contains(config, "Protocols h2 http/1.1") ||
		!strings.Contains(config, `Header always set Strict-Transport-Security "max-age=86400"`) {
		t.Fatal("HTTPS preferences did not reach Apache", config)
	}
	s.HTTPS = &httpsSettings{}
	if config := apacheConfig(s, names(s)); strings.Contains(config, "*:443") || strings.Contains(config, "Strict-Transport-Security") {
		t.Fatal("disabled HTTPS still configured a TLS host", config)
	}
}

func TestSelfSignedCertificateAndApacheSelection(t *testing.T) {
	s := site{ID: "wp0123456789ab", Domain: "example.test", Aliases: []string{"shop.example.test"}, Enabled: true}
	root := t.TempDir()
	generation, err := createSelfSigned(root, names(s))
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(root, generation, "fullchain.pem")
	keyFile := filepath.Join(root, generation, "privkey.pem")
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	cert := readCertificate(certFile)
	if !covers(cert, names(s)) {
		t.Fatal("certificate must cover both the main domain and its alias")
	}
	trust := x509.NewCertPool()
	trust.AddCert(cert)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: trust, DNSName: s.Domain}); err != nil {
		t.Fatal(err)
	}
	s.SelfSigned = generation
	if path := s.tlsPath("fullchain.pem"); path != certificatePath(s.ID, "fullchain.pem") {
		t.Fatalf("creating a certificate changed the default selection: %s", path)
	}
	s.HTTPS = &httpsSettings{Enabled: true, SelfSigned: true}
	config := apacheConfig(s, certificateNames(cert, names(s)))
	dir := filepath.Join(settings, "site-tls", s.ID, generation)
	if !strings.Contains(config, "SSLCertificateFile "+filepath.Join(dir, "fullchain.pem")) ||
		!strings.Contains(config, "SSLCertificateKeyFile "+filepath.Join(dir, "privkey.pem")) {
		t.Fatal(config)
	}
}

func TestArchivedDomainCanBeReused(t *testing.T) {
	archived := site{ID: "wp0123456789ab", Domain: "example.test", Aliases: []string{"www.example.test"}, DeletedAt: "2026-11-27T00:00:00Z"}
	replacement := site{ID: "wpaaaaaaaaaaaa"}
	if err := configure(&replacement, action{Domain: archived.Domain, Aliases: archived.Aliases[0], PHP: "8.5"}, []site{archived}, "panel.example.test"); err != nil {
		t.Fatal(err)
	}
	if err := configure(&archived, action{Domain: archived.Domain, PHP: "8.5"}, []site{replacement}, "panel.example.test"); err == nil {
		t.Fatal("restoration must reject a domain in use")
	}
}

func TestSharedSiteOwner(t *testing.T) {
	legacy := site{ID: "wp0123456789ab", Domain: "legacy.example.test"}
	archived := site{ID: "wpaaaaaaaaaaaa", User: "wpuser", Domain: "example.test", DeletedAt: "2026-11-27T00:00:00Z"}
	sites := []site{legacy, archived, {ID: "wpbbbbbbbbbbbb", User: "wpuser", Domain: "other.example.test"}}
	for _, login := range []string{legacy.ID, archived.User} {
		if got, create, err := siteOwner(action{Owner: login}, sites); got != login || create || err != nil {
			t.Fatalf("existing owner %s: got %q, %t, %v", login, got, create, err)
		}
	}
	if got, create, err := siteOwner(action{NewOwner: "client_1"}, sites); got != "client_1" || !create || err != nil {
		t.Fatalf("new owner: got %q, %t, %v", got, create, err)
	}
	for _, a := range []action{{Owner: "root"}, {NewOwner: "wpuser"}, {NewOwner: "../root"}, {}} {
		if _, _, err := siteOwner(a, sites); err == nil {
			t.Errorf("accepted invalid owner: %+v", a)
		}
	}
	if got := sftpAccounts(sites); len(got) != 2 || got[0].Login != legacy.ID || got[0].Start != "/www" || got[1].Login != archived.User || got[1].Start != "/" {
		t.Fatalf("incorrect SFTP inventory: %+v", got)
	}
	if got := sftpAccounts([]site{archived}); len(got) != 1 || got[0].Login != archived.User {
		t.Fatalf("owner disappears when all sites are archived: %+v", got)
	}
	if got := sitePath(legacy); got != filepath.Join(webRoot, legacy.ID, "www") {
		t.Fatalf("invalid legacy path: %s", got)
	}
	created := site{ID: "wpcccccccccccc", User: archived.User}
	a := action{Domain: " EXAMPLE.TEST. ", PHP: "8.5"}
	if err := configure(&created, a, sites, ""); err == nil {
		t.Fatal("the archived directory can be overwritten")
	}
	created.User = "client_1"
	if err := configure(&created, a, sites, ""); err != nil {
		t.Fatal(err)
	}
	if got := sitePath(created); got != filepath.Join(webRoot, "client_1", "example.test", "www") {
		t.Fatalf("invalid site path: %s", got)
	}
	if cfg := fpmConfig(created); !strings.Contains(cfg, "user = client_1\n") || !strings.Contains(cfg, "listen = /run/php/"+created.ID+".sock") {
		t.Fatalf("pool ownership or socket identity changed incorrectly: %s", cfg)
	}
	if err := configure(&created, action{Domain: "renamed.example.test", PHP: "8.5"}, sites, ""); err == nil {
		t.Fatal("accepted a change to the primary domain")
	}
	if err := configure(&created, action{PHP: "7.4", Aliases: "alias.example.test"}, sites, ""); err != nil || created.Domain != "example.test" || created.PHP != "7.4" {
		t.Fatalf("ordinary site edit failed: %+v, %v", created, err)
	}
}

func TestCronAndKeyValidation(t *testing.T) {
	job, err := validateCron("*/10 0-4 1,15 * 0-6", "date '+%H:%M' >> job.log")
	if err != nil || !strings.Contains(job.Command, "%H") {
		t.Fatalf("cannot store job: %+v %v", job, err)
	}
	for _, schedule := range []string{"60 * * * *", "* 25 * * *", "* * * * *\n00", "@reboot", "1/2 * * * *"} {
		if _, err := validateCron(schedule, "date"); err == nil {
			t.Errorf("accepted cron schedule %q", schedule)
		}
	}
	if _, err := validateCron("0 * * * *", "date\nroot command"); err == nil {
		t.Fatal("accepted multiline command")
	}
	if _, err := validateKey("command=whoami ssh-ed25519 AAAA"); err == nil {
		t.Fatal("accepted key with an OpenSSH option")
	}
	if value, err := validateKey("ssh-ed25519 AAAA comment"); err != nil || value != "ssh-ed25519 AAAA" {
		t.Fatal(value, err)
	}
}

func TestConfigurationRollback(t *testing.T) {
	dir := t.TempDir()
	oldPath, newPath := filepath.Join(dir, "old.conf"), filepath.Join(dir, "new.conf")
	if err := os.WriteFile(oldPath, []byte("previous"), 0644); err != nil {
		t.Fatal(err)
	}
	checks := 0
	commits := 0
	err := changeConfiguration([]configFile{{oldPath, "changed", 0644}, {newPath, "new", 0644}}, func() error {
		checks++
		if checks == 1 {
			return errors.New("invalid Apache configuration")
		}
		return nil
	}, func() error {
		commits++
		return nil
	})
	old, _ := os.ReadFile(oldPath)
	if err == nil || checks != 2 || commits != 0 || string(old) != "previous" {
		t.Fatalf("old config not reapplied: %s %v", old, err)
	}
	if _, err := os.Stat(newPath); !os.IsNotExist(err) {
		t.Fatal("new config survived a rollback", err)
	}
}

type rpcTransport func(*http.Request) (*http.Response, error)

func (transport rpcTransport) RoundTrip(r *http.Request) (*http.Response, error) { return transport(r) }

func TestPanelBrandAssets(t *testing.T) {
	const host = "panel.example.test"
	digest := sha256.Sum256([]byte("test-secret"))
	p := newPanel(host, hex.EncodeToString(digest[:]), nil)
	login := httptest.NewRecorder()
	p.request(login, httptest.NewRequest("GET", "https://"+host+"/", nil))
	if login.Code != 200 || !strings.Contains(login.Body.String(), `rel="icon" href="/favicon.svg"`) {
		t.Fatal("login page is missing the favicon link")
	}
	csp := login.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "font-src 'self';") || !strings.Contains(csp, "img-src 'self';") {
		t.Fatalf("panel CSP blocks local brand assets: %s", csp)
	}
	for path, contentType := range map[string]string{"/favicon.svg": "image/svg+xml", "/roboto.ttf": "font/ttf"} {
		asset := httptest.NewRecorder()
		p.request(asset, httptest.NewRequest("GET", "https://"+host+path, nil))
		if asset.Code != 200 || asset.Header().Get("Content-Type") != contentType || asset.Body.Len() == 0 {
			t.Errorf("asset %s returned status %d, type %q and %d bytes", path, asset.Code, asset.Header().Get("Content-Type"), asset.Body.Len())
		}
	}
}

func TestPanelLoginAndAction(t *testing.T) {
	const origin = "https://panel.example.test"
	var recorded action
	logRequests := 0
	digest := sha256.Sum256([]byte("test-secret"))
	p := newPanel("panel.example.test", hex.EncodeToString(digest[:]), &http.Client{Transport: rpcTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/logs" {
			logRequests++
			if r.URL.Query().Get("site") != "wp0123456789ab" {
				t.Fatal("requested logs for the wrong site")
			}
			data, _ := json.Marshal(siteLogs{Access: logExcerpt{Text: "<script>from-log</script>"}})
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(data)))}, nil
		}
		if r.Method == "POST" {
			if err := json.NewDecoder(r.Body).Decode(&recorded); err != nil {
				return nil, err
			}
			return &http.Response{StatusCode: 202, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		response, _ := json.Marshal(snapshot{
			Sites: []site{
				{ID: "wp0123456789ab", Domain: "example.test", User: "wpuser", PHP: "7.4", Enabled: true, Database: true, DBName: "site_db", DBUser: "app_user", Backups: []string{"test.sql.gz.age"}, Keep: 14, Cron: []cronJob{{Schedule: "0 * * * *", Command: "echo <script>"}}},
				{ID: "wpffffffffffff", Domain: "pending.example.test", User: "wpuser", PHP: "8.5", Enabled: true},
			},
			DatabaseUsers:        []string{"app_user"},
			NginxAvailable:       true,
			SFTPAccounts:         []sftpAccount{{Login: "wpuser", Key: "ssh-ed25519 AAAA", Start: "/"}},
			Certificates:         map[string]string{"wp0123456789ab": "До 01.01.2027"},
			WildcardCertificates: map[string]bool{"wp0123456789ab": true},
			Services:             []serviceStatus{{Unit: "mysql.service", Name: "MySQL", Status: "Работает", Action: "restart"}},
		})
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(response)))}, nil
	})})
	p.phpMyAdmin = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/phpmyadmin/index.php" || r.URL.Query().Get("db") != "wp0123456789ab" {
			t.Errorf("phpMyAdmin request changed: %s", r.URL)
		}
		if w.Header().Get("Content-Security-Policy") != "" {
			t.Error("panel CSP would block phpMyAdmin assets")
		}
		w.WriteHeader(204)
	})
	submit := func(path string, values url.Values, cookie *http.Cookie, requestOrigin, fetchSite string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", origin+path, strings.NewReader(values.Encode()))
		if requestOrigin != "" {
			r.Header.Set("Origin", requestOrigin)
		}
		if fetchSite != "" {
			r.Header.Set("Sec-Fetch-Site", fetchSite)
		}
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		out := httptest.NewRecorder()
		p.request(out, r)
		return out
	}
	loginForm := url.Values{"password": {"test-secret"}}
	for _, headers := range [][2]string{{"null", "cross-site"}, {"null", "same-site"}, {"null", ""}, {"", ""}, {"https://external.example.test", "same-origin"}} {
		if response := submit("/login", loginForm, nil, headers[0], headers[1]); response.Code != 403 {
			t.Errorf("login accepted untrusted headers %q: %d", headers, response.Code)
		}
	}
	for _, headers := range [][2]string{{origin, ""}, {"", "same-origin"}} {
		if response := submit("/login", loginForm, nil, headers[0], headers[1]); response.Code != 303 {
			t.Errorf("login rejected same-origin headers %q: %d", headers, response.Code)
		}
	}
	login := submit("/login", loginForm, nil, "null", "same-origin")
	if login.Code != 303 {
		t.Fatal(login.Code, login.Body.String())
	}
	cookies := login.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatal("login did not set a secure session")
	}
	get := httptest.NewRequest("GET", origin+"/", nil)
	get.AddCookie(cookies[0])
	out := httptest.NewRecorder()
	p.request(out, get)
	if policy := out.Header().Get("Referrer-Policy"); policy != "same-origin" {
		t.Errorf("unexpected referrer policy: %q", policy)
	}
	if out.Code != 200 || !strings.Contains(out.Body.String(), "example.test") || !strings.Contains(out.Body.String(), `class="sites-table"`) {
		t.Fatal("dashboard did not render the inventory", out.Code, out.Body.String())
	}
	if body := out.Body.String(); !strings.Contains(body, `<option value="wpuser">wpuser</option>`) || strings.Count(body, `name="key"`) != 1 {
		t.Fatal("missing owner selection or shared SFTP form")
	}
	if body := out.Body.String(); !strings.Contains(body, `name="web-server"`) || !strings.Contains(body, `<option value="nginx">Nginx</option>`) {
		t.Fatal("the new site form did not offer the two web servers")
	}
	details := httptest.NewRequest("GET", origin+"/?site=wp0123456789ab&section=database", nil)
	details.AddCookie(cookies[0])
	detailOut := httptest.NewRecorder()
	p.request(detailOut, details)
	if body := detailOut.Body.String(); detailOut.Code != 200 || !strings.Contains(body, "&lt;script&gt;") ||
		!strings.Contains(body, `id="database-wp0123456789ab" open`) {
		t.Fatal("site details did not render the selected section safely")
	}
	if !strings.Contains(detailOut.Body.String(), "/phpmyadmin/index.php?route=/database/structure&amp;db=site_db") {
		t.Fatal("database card is missing the phpMyAdmin link")
	}
	dbView := httptest.NewRequest("GET", origin+"/?site=wpffffffffffff&section=database", nil)
	dbView.AddCookie(cookies[0])
	dbOut := httptest.NewRecorder()
	p.request(dbOut, dbView)
	for _, control := range []string{`name="db-name"`, `name="db-user"`, `<option value="app_user">app_user</option>`, `name="new-db-user"`, `name="db-password" type="password"`, `data-generate-password`, `src="/database.js"`} {
		if dbOut.Code != 200 || !strings.Contains(dbOut.Body.String(), control) {
			t.Fatalf("expected database control %q", control)
		}
	}
	asset := httptest.NewRecorder()
	p.request(asset, httptest.NewRequest("GET", origin+"/database.js", nil))
	if asset.Code != 200 || asset.Header().Get("Content-Type") != "text/javascript; charset=utf-8" || !strings.Contains(asset.Body.String(), "getRandomValues") {
		t.Fatal("password generator script was not served")
	}
	if body := detailOut.Body.String(); !strings.Contains(body, `href="/#sftp-user-wpuser"`) || !strings.Contains(body, `/example.test/www`) ||
		!strings.Contains(body, `<option value="wpuser" selected>wpuser</option>`) || strings.Contains(body, `name="domain" value="example.test"`) {
		t.Fatal("site details did not show the fixed domain, owner and path")
	}
	httpsView := httptest.NewRequest("GET", origin+"/?site=wp0123456789ab&section=https", nil)
	httpsView.AddCookie(cookies[0])
	httpsOut := httptest.NewRecorder()
	p.request(httpsOut, httpsView)
	for _, control := range []string{`id="https-wp0123456789ab" open`, `name="https-certificate"`, `value="cert-self-signed"`, `name="https-redirect" checked`, `name="hsts" disabled`, `name="http2" disabled`, `name="delete-confirmation"`, `name="certificate-mode"`, `value="wildcard" selected>Wildcard (*.example.test)`} {
		if httpsOut.Code != 200 || !strings.Contains(httpsOut.Body.String(), control) {
			t.Fatalf("expected site control %q", control)
		}
	}
	for term, found := range map[string]bool{"EXAMPLE": true, "elsewhere.test": false} {
		request := httptest.NewRequest("GET", origin+"/?q="+url.QueryEscape(term), nil)
		request.AddCookie(cookies[0])
		result := httptest.NewRecorder()
		p.request(result, request)
		if result.Code != 200 || strings.Contains(result.Body.String(), `class="domain-link"`) != found {
			t.Fatalf("unexpected site search result for %q", term)
		}
	}
	if body := out.Body.String(); !strings.Contains(body, `name="service-confirmed" required`) || !strings.Contains(body, "Перезапустить MySQL") {
		t.Fatal("MySQL restart confirmation is missing")
	}
	for _, probe := range []struct {
		site   string
		cookie *http.Cookie
	}{
		{"wp0123456789ab", nil},
		{"wpaaaaaaaaaaaa", cookies[0]},
		{"wp0123456789ab", cookies[0]},
	} {
		req := httptest.NewRequest("GET", origin+"/?logs="+probe.site, nil)
		if probe.cookie != nil {
			req.AddCookie(probe.cookie)
		}
		result := httptest.NewRecorder()
		p.request(result, req)
		wantLogs := probe.cookie != nil && probe.site == "wp0123456789ab"
		if body := result.Body.String(); strings.Contains(body, "&lt;script&gt;from-log&lt;/script&gt;") != wantLogs || strings.Contains(body, "<script>from-log") {
			t.Fatal("unexpected or unsafe log rendering")
		}
	}
	if logRequests != 1 {
		t.Fatalf("expected one authorized log request, got %d", logRequests)
	}
	if response := submit("/phpmyadmin/index.php", nil, cookies[0], "https://external.example.test", "same-site"); response.Code != 403 {
		t.Fatal("phpMyAdmin accepted a POST from another origin")
	}
	for _, test := range []struct {
		cookie *http.Cookie
		status int
	}{{nil, 303}, {&http.Cookie{Name: sessionCookie, Value: "forged"}, 303}, {cookies[0], 204}} {
		request := httptest.NewRequest("GET", origin+"/phpmyadmin/index.php?db=wp0123456789ab", nil)
		if test.cookie != nil {
			request.AddCookie(test.cookie)
		}
		response := httptest.NewRecorder()
		p.request(response, request)
		if response.Code != test.status {
			t.Errorf("phpMyAdmin status = %d, want %d", response.Code, test.status)
		}
	}
	actionForm := url.Values{"op": {"create"}, "domain": {"new.example.test"}, "php": {"8.5"}, "enabled": {"on"}, "new-owner": {"newuser"}, "web-server": {"nginx"}}
	if response := submit("/action", actionForm, cookies[0], "null", "same-origin"); response.Code != 403 {
		t.Fatal("missing CSRF token accepted")
	}
	actionForm.Set("csrf", p.mac("csrf-"+p.session(get)))
	if response := submit("/action", actionForm, cookies[0], "https://external.example.test", "same-origin"); response.Code != 403 {
		t.Fatal("foreign origin accepted")
	}
	if response := submit("/action", actionForm, cookies[0], "null", "same-origin"); response.Code != 303 || recorded.Domain != "new.example.test" || !recorded.Enabled || recorded.NewOwner != "newuser" || recorded.WebServer != "nginx" {
		t.Fatal("valid action failed", response.Code, recorded)
	}
	keyForm := url.Values{"op": {"key"}, "owner": {"wpuser"}, "csrf": {actionForm.Get("csrf")}, "key": {"ssh-ed25519 AAAA"}}
	if response := submit("/action", keyForm, cookies[0], "null", "same-origin"); response.Code != 303 ||
		response.Header().Get("Location") != "/#sftp-user-wpuser" || recorded.Owner != "wpuser" || recorded.ID != "" || recorded.Key != keyForm.Get("key") {
		t.Fatal("SFTP key form did not target the account", response.Code, recorded)
	}
	dbForm := url.Values{"op": {"database"}, "site": {"wpffffffffffff"}, "csrf": {actionForm.Get("csrf")}, "db-name": {"new_db"}, "db-user": {"app_user"}}
	if response := submit("/action", dbForm, cookies[0], "null", "same-origin"); response.Code != 303 ||
		response.Header().Get("Location") != "/?site=wpffffffffffff&section=database" || recorded.DBName != "new_db" || recorded.DBUser != "app_user" || recorded.DBPassword != "" {
		t.Fatal("database form did not reach the worker")
	}
	dbForm.Del("db-user")
	dbForm.Set("new-db-user", "new_user")
	dbForm.Set("db-password", ` test '"\+& `)
	if response := submit("/action", dbForm, cookies[0], "null", "same-origin"); response.Code != 303 || recorded.DBUser != "" || recorded.NewDBUser != "new_user" || recorded.DBPassword != dbForm.Get("db-password") {
		t.Fatal("database form did not submit the new user")
	}
	gitForm := url.Values{
		"op": {"git-deploy"}, "site": {"wp0123456789ab"}, "csrf": {actionForm.Get("csrf")},
		"git-repository": {"https://github.com/example/site.git"}, "git-ref": {"release/main"},
	}
	if response := submit("/action", gitForm, cookies[0], "null", "same-origin"); response.Code != 303 ||
		recorded.Name != "git-deploy" || recorded.ID != "wp0123456789ab" || recorded.GitRepository != gitForm.Get("git-repository") || recorded.GitRef != gitForm.Get("git-ref") {
		t.Fatal("Git form did not reach the worker", response.Code, recorded)
	}
	subdomainForm := url.Values{
		"op": {"subdomain-create"}, "site": {"wp0123456789ab"}, "csrf": {actionForm.Get("csrf")}, "domain": {"shop"}, "owner": {"wpuser"},
	}
	if response := submit("/action", subdomainForm, cookies[0], "null", "same-origin"); response.Code != 303 ||
		response.Header().Get("Location") != "/?subdomains=wp0123456789ab#subdomains-wp0123456789ab" ||
		recorded.Name != "subdomain-create" || recorded.ID != "wp0123456789ab" || recorded.Domain != "shop" || recorded.Owner != "wpuser" {
		t.Fatal("subdomain form did not reach the worker", response.Code, recorded)
	}
	subdomainForm.Set("op", "subdomain-edit")
	subdomainForm.Set("subdomain-root", "www/shop/public")
	if response := submit("/action", subdomainForm, cookies[0], "null", "same-origin"); response.Code != 303 ||
		response.Header().Get("Location") != "/?subdomains=wp0123456789ab#subdomains-wp0123456789ab" ||
		recorded.Name != "subdomain-edit" || recorded.SubdomainRoot != "www/shop/public" {
		t.Fatal("subdomain directory did not reach the worker", response.Code, recorded)
	}
	serviceForm := url.Values{
		"op": {"service"}, "csrf": {actionForm.Get("csrf")}, "service-unit": {"mysql.service"},
		"service-operation": {"restart"}, "service-confirmed": {"on"},
	}
	if response := submit("/action", serviceForm, cookies[0], "null", "same-origin"); response.Code != 303 ||
		recorded.Name != "service" || recorded.ServiceUnit != "mysql.service" || recorded.ServiceOperation != "restart" || !recorded.ServiceConfirmed {
		t.Fatal("service form did not reach the worker", response.Code, recorded)
	}
	danger := url.Values{"op": {"delete-site"}, "site": {"wp0123456789ab"}, "csrf": {actionForm.Get("csrf")}, "delete-confirmation": {"example.test"}}
	if response := submit("/action", danger, cookies[0], "null", "same-origin"); response.Code != 303 || response.Header().Get("Location") != "/#sites" || recorded.DeleteConfirmation != "example.test" {
		t.Fatal("delete confirmation did not reach the worker")
	}
	tlsForm := url.Values{"op": {"https-save"}, "site": {"wp0123456789ab"}, "csrf": {actionForm.Get("csrf")}, "https-certificate": {"letsencrypt"}, "hsts": {"on"}, "http2": {"on"}}
	if response := submit("/action", tlsForm, cookies[0], "null", "same-origin"); response.Code != 303 ||
		recorded.HTTPSCertificate != "letsencrypt" || !recorded.HTTPS.HSTS || !recorded.HTTPS.HTTP2 || recorded.HTTPS.Redirect {
		t.Fatal("HTTPS preferences did not reach the worker")
	}
	tlsForm.Set("op", "cert-self-signed")
	if response := submit("/action", tlsForm, cookies[0], "null", "same-origin"); response.Code != 303 ||
		response.Header().Get("Location") != "/?site=wp0123456789ab&section=https" || recorded.Name != "cert-self-signed" || recorded.ID != "wp0123456789ab" {
		t.Fatal("self-signed certificate action did not reach the worker")
	}
	tlsForm.Set("op", "cert")
	for _, mode := range []string{"ordinary", "wildcard"} {
		tlsForm.Set("certificate-mode", mode)
		if response := submit("/action", tlsForm, cookies[0], "null", "same-origin"); response.Code != 303 ||
			response.Header().Get("Location") != "/?site=wp0123456789ab&section=https" || recorded.Name != "cert" || recorded.CertificateMode != mode {
			t.Fatalf("certificate mode %q did not reach the worker", mode)
		}
	}
}

func TestGitSource(t *testing.T) {
	const repository = "https://github.com/example/site.git"
	for _, ref := range []string{"", "main", "release/stable", "v1.2.3"} {
		if source, target, err := gitSource(" "+repository+" ", ref); err != nil || source != repository || target != ref {
			t.Fatalf("valid source rejected: %q, %q, %v", source, target, err)
		}
	}
	for _, probe := range [][2]string{
		{"file:///tmp/repo", ""}, {"git@github.com:example/site", ""}, {"https://user:secret@github.com/example/site", ""},
		{"https://github.com/example/site?token=secret", ""}, {"https://github.com:8443/example/site", ""},
		{"https://github.com", ""}, {"https://localhost/site", ""}, {repository, "--upload-pack"}, {repository, "main\n--help"},
	} {
		if _, _, err := gitSource(probe[0], probe[1]); err == nil {
			t.Fatalf("accepted invalid source: %q", probe)
		}
	}
}

func TestServiceAction(t *testing.T) {
	for _, test := range []struct {
		unit, operation string
		confirmed       bool
	}{
		{"sshd.service", "start", true},
		{"apache2.service", "stop", true},
		{"apache2.service", "restart", true},
		{"mysql.service", "reload", true},
		{"mysql.service", "restart", false},
	} {
		if _, err := manageService(test.unit, test.operation, test.confirmed); err == nil {
			t.Fatalf("accepted unsupported or unconfirmed request: %+v", test)
		}
	}
}

func TestTailLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	if result := readLog(path); result.Text != "" || result.Message == "" {
		t.Fatal("missing log returned no status")
	}
	input := strings.Repeat("x", logMaxBytes+1) + "\n" + strings.Repeat("old\n", logMaxLines) + strings.Repeat("recent\n", logMaxLines-1) + "last"
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := tailLog(path); err != nil || got != strings.Repeat("recent\n", logMaxLines-1)+"last" {
		t.Fatalf("unexpected log excerpt length %d: %v", len(got), err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("x", logMaxBytes+1)+"\nshort\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := tailLog(path); err != nil || got != "short" {
		t.Fatalf("partial first line was retained: %v", err)
	}
}

func TestBackupIntegrity(t *testing.T) {
	file := filepath.Join(t.TempDir(), "copy.age")
	if err := os.WriteFile(file, []byte("encrypted archive"), 0600); err != nil {
		t.Fatal(err)
	}
	first, err := archiveHash(file)
	if err != nil || len(first) != 64 {
		t.Fatal(first, err)
	}
	if err := os.WriteFile(file, []byte("different archive"), 0600); err != nil {
		t.Fatal(err)
	}
	second, err := archiveHash(file)
	if err != nil || first == second {
		t.Fatal("archive substitution was not detected", err)
	}
}

func TestPanelIPAccess(t *testing.T) {
	const endpoint = "192.0.2.10:8888"
	const domain = "panel.example.test"
	digest := sha256.Sum256([]byte("test-secret"))
	p := newPanel(domain, hex.EncodeToString(digest[:]), &http.Client{})
	p.ipEndpoint = endpoint

	for _, test := range []struct {
		host, origin string
		want         int
	}{
		{endpoint, "https://" + endpoint, http.StatusSeeOther},
		{domain, "https://" + domain, http.StatusSeeOther},
		{endpoint, "https://" + domain, http.StatusForbidden},
		{domain, "https://" + endpoint, http.StatusForbidden},
		{endpoint, "https://192.0.2.10", http.StatusForbidden},
		{"192.0.2.10:9999", "https://192.0.2.10:9999", http.StatusMisdirectedRequest},
		{"192.0.2.10", "https://192.0.2.10", http.StatusMisdirectedRequest},
	} {
		r := httptest.NewRequest("POST", "https://"+test.host+"/login", strings.NewReader("password=test-secret"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", test.origin)
		out := httptest.NewRecorder()
		p.request(out, r)
		if out.Code != test.want {
			t.Fatalf("%s, origin %s: status %d, want %d", test.host, test.origin, out.Code, test.want)
		}
		if out.Code == http.StatusSeeOther {
			cookies := out.Result().Cookies()
			if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Domain != "" {
				t.Fatal("expected a secure host-only session cookie")
			}
		}
	}
	p.domain = ""
	r := httptest.NewRequest("GET", "https://"+endpoint+"/", nil)
	out := httptest.NewRecorder()
	p.request(out, r)
	if out.Code != http.StatusOK || !strings.Contains(out.Body.String(), endpoint) {
		t.Fatal("IP-only panel did not render its login page")
	}
}
