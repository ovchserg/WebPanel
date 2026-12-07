package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestWebRulesValidationAndHostScope(t *testing.T) {
	rules, err := parseWebRules("301 /old.html /new\n302 /temporary https://new.example.test/", "cache-control: no-cache\r\nX-Robots-Tag: noindex")
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []struct{ redirects, headers string }{
		{redirects: "200 /old /new"},
		{redirects: "301 /.well-known/acme-challenge/token /new"},
		{redirects: "301 /old //other.example.test"},
		{redirects: "301 /old /%5cother.example.test"},
		{redirects: "301 /old /old?new=1"},
		{redirects: "301 /old /new\n302 /old /elsewhere"},
		{headers: "Set-Cookie: token=value"},
		{headers: "Cache-Control: expr=example"},
		{headers: "Cache-Control: no-cache\ncache-control: private"},
		{headers: "Cache-Control: no-cache\"\nX-Frame-Options: DENY"},
		{headers: "Cache-Control: ${EXAMPLE}"},
	} {
		if _, err := parseWebRules(invalid.redirects, invalid.headers); err == nil {
			t.Errorf("accepted invalid rules: %+v", invalid)
		}
	}
	s := site{
		ID: "wp0123456789ab", Domain: "example.test", Enabled: true,
		Aliases:        []string{"www.example.test", "shop.example.test"},
		SubdomainRoots: map[string]string{"shop.example.test": "shop"},
		WebRules:       map[string]siteWebRules{"nginx": rules, "apache": rules},
	}
	for _, probe := range []struct {
		server, custom, alias, redirect, header, unchanged string
	}{
		{"nginx", "server_name shop.example.test;", "server_name example.test www.example.test;", "location = /old.html", "add_header Cache-Control \"no-cache\" always;", "return 301 https://example.test$request_uri"},
		{"apache", "ServerName shop.example.test", "ServerAlias www.example.test", `RedirectMatch 301 "^/old\.html$" "/new"`, `Header always set Cache-Control "no-cache"`, "IncludeOptional /etc/webpanel/apache-sites/example.test.conf"},
	} {
		config, separator := nginxSiteConfig(s, names(s), false), "server {"
		if probe.server == "apache" {
			config, separator = apacheConfig(s, names(s)), "<VirtualHost "
		}
		if !strings.Contains(config, probe.unchanged) {
			t.Errorf("%s lost existing configuration", probe.server)
		}
		var applied int
		for _, host := range strings.Split(config, separator) {
			hasRule := strings.Contains(host, probe.redirect) && strings.Contains(host, probe.header)
			if hasRule {
				applied++
				if strings.Contains(host, probe.custom) || !strings.Contains(host, probe.alias) {
					t.Errorf("%s added rules to wrong host: %s", probe.server, host)
				}
			}
		}
		if applied != 1 {
			t.Errorf("%s scoped rules to %d blocks, want one serving HTTPS block", probe.server, applied)
		}
	}
	mixed := siteWebConfigs(s, names(s), true, false)
	if !strings.Contains(mixed[0].content, `Header always set Cache-Control`) ||
		!strings.Contains(mixed[1].content, `proxy_hide_header Cache-Control;`) ||
		!strings.Contains(mixed[1].content, "proxy_pass https://127.0.0.1:8443") {
		t.Fatal("configured rules did not reach both servers in mixed mode")
	}
}

func TestPanelSiteWebConfig(t *testing.T) {
	const id = "wp0123456789ab"
	const host = "panel.example.test"
	var sent action
	client := &http.Client{Transport: rpcTransport(func(req *http.Request) (*http.Response, error) {
		response := httptest.NewRecorder()
		switch req.URL.Path {
		case "/":
			if req.Method == http.MethodPost {
				if err := json.NewDecoder(req.Body).Decode(&sent); err != nil {
					t.Fatal(err)
				}
				response.WriteHeader(http.StatusAccepted)
				break
			}
			_ = json.NewEncoder(response).Encode(snapshot{Sites: []site{{ID: id, Domain: "site.test", PHP: "8.5", Enabled: true}}})
		case "/site-web-config":
			if req.URL.Query().Get("site") != id {
				t.Fatal(req.URL)
			}
			_ = json.NewEncoder(response).Encode(webConfigView{Servers: []webConfigServer{{
				Server: "apache", Label: "Apache", Path: siteWebConfigPath(id, "apache"),
				Content: "<VirtualHost *:80>\n", Revision: "version",
			}}})
		case "/site-web-config-result":
			if req.URL.Query().Get("job") != sent.WebConfigJob {
				t.Fatal(req.URL)
			}
			_ = json.NewEncoder(response).Encode(webConfigJob{Done: true, Error: "проверка не пройдена"})
		default:
			t.Fatalf("unexpected worker request: %s", req.URL)
		}
		return response.Result(), nil
	})}
	digest := sha256.Sum256([]byte("test"))
	p := newPanel(host, hex.EncodeToString(digest[:]), client)
	value := "fixture-" + strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	csrf := p.mac("csrf-" + value)
	send := func(method, path string, form url.Values, signed bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "https://"+host+path, strings.NewReader(form.Encode()))
		if signed {
			request.AddCookie(&http.Cookie{Name: sessionCookie, Value: value + "." + p.mac(value)})
		}
		if method == http.MethodPost {
			request.Header.Set("Origin", "https://"+host)
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		p.request(response, request)
		return response
	}
	if response := send(http.MethodGet, "/site-web-config-data?site="+id, nil, false); response.Code != http.StatusForbidden {
		t.Fatal("configuration data is accessible without a session")
	}
	response := send(http.MethodGet, "/?site="+id+"&section=web-config", nil, true)
	if !strings.Contains(response.Header().Get("Content-Security-Policy"), "connect-src 'self'") {
		t.Fatal("browser requests to the preview and apply endpoints are prohibited")
	}
	for _, want := range []string{"Проверить и применить", "&lt;VirtualHost *:80&gt;", "/site-config.js"} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), want) {
			t.Fatalf("site section missing %q, HTTP %d", want, response.Code)
		}
	}
	form := url.Values{
		"site": {id}, "op": {"site-web-config-preview"}, "web-server": {"apache"},
		"redirects": {"301 /old /new"}, "revision": {"version"},
	}
	if response := send(http.MethodPost, "/action", form, true); response.Code != http.StatusForbidden {
		t.Fatal("preview was accessible without a CSRF token")
	}
	form.Set("csrf", csrf)
	response = send(http.MethodPost, "/action", form, true)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "RedirectMatch 301") {
		t.Fatalf("preview returned %d: %s", response.Code, response.Body)
	}
	form.Set("op", "site-web-config")
	response = send(http.MethodPost, "/action", form, true)
	if response.Code != http.StatusAccepted || sent.WebRevision != "version" || !webConfigJobPattern.MatchString(sent.WebConfigJob) {
		t.Fatalf("apply returned %d: %s", response.Code, response.Body)
	}
	response = send(http.MethodGet, "/site-web-config-result?job="+sent.WebConfigJob, nil, true)
	body, _ := io.ReadAll(response.Result().Body)
	if response.Code != http.StatusOK || !strings.Contains(string(body), "проверка не пройдена") {
		t.Errorf("result returned %d: %s", response.Code, body)
	}
}
