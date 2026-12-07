package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSubdomainRoots(t *testing.T) {
	s := site{ID: "wp0123456789ab", User: "wpuser", Domain: "site.test", PHP: "8.5", Enabled: true, Root: "public",
		Aliases:        []string{"www.site.test", "shop.site.test", "api.site.test"},
		SubdomainRoots: map[string]string{"shop.site.test": "shop", "api.site.test": "www/api"},
	}
	covered := []string{"site.test", "www.site.test", "shop.site.test"}
	base := filepath.Join(webRoot, s.User, s.Domain)
	shop := filepath.Join(base, "shop")
	api := filepath.Join(base, "www", "api")
	main := filepath.Join(base, "www", "public")
	for _, loopback := range []bool{false, true} {
		apache := apacheSiteConfig(s, covered, loopback)
		shopHost, apiHost := "shop.site.test", "api.site.test"
		if loopback {
			shopHost, apiHost = "https://shop.site.test:443", "http://api.site.test:80"
		}
		for _, want := range []string{
			"ServerName " + shopHost + "\n", "ServerName " + apiHost + "\n",
			"DocumentRoot \"" + shop + "\"", "DocumentRoot \"" + api + "\"", "DocumentRoot \"" + main + "\"",
			"<Directory \"" + base + "\">\n    Options -FollowSymLinks -SymLinksIfOwnerMatch\n",
			"ServerAlias www.site.test\n", "fcgi://localhost/",
		} {
			if !strings.Contains(apache, want) {
				t.Errorf("missing Apache configuration %q", want)
			}
		}
		if got := strings.Count(apache, "<Directory \""+base+"\">\n"); got != 3 {
			t.Errorf("expected a domain directory policy in all three Apache vhosts, got %d", got)
		}
	}
	s.WebServer = "nginx"
	nginx := nginxSiteConfig(s, covered, false)
	for _, want := range []string{
		"listen 443 ssl;\n    listen [::]:443 ssl;\n    server_name shop.site.test;",
		"return 301 https://shop.site.test$request_uri",
		"server_name site.test www.site.test;",
		"root \"" + shop + "\";", "root \"" + api + "\";", "root \"" + main + "\";",
		"disable_symlinks on from=" + base + ";", "disable_symlinks if_not_owner from=" + base + ";",
	} {
		if !strings.Contains(nginx, want) {
			t.Errorf("missing Nginx configuration %q", want)
		}
	}
	for _, group := range siteHostGroups(s, covered) {
		if group.hosts[0] == "api.site.test" && (group.port != 80 || group.redirect || group.subdomainRoot != "www/api") {
			t.Errorf("uncovered API should serve HTTP from its own directory: %+v", group)
		}
	}
	settings := action{Domain: s.Domain, PHP: s.PHP, Root: s.Root, Aliases: "api.site.test, www.site.test"}
	if err := configure(&s, settings, nil, ""); err != nil {
		t.Fatal(err)
	}
	if len(s.SubdomainRoots) != 1 || s.SubdomainRoots["api.site.test"] != "www/api" {
		t.Fatalf("alias changes must preserve only the remaining bindings: %v", s.SubdomainRoots)
	}
	if got := subdomainBase(site{ID: s.ID}); got != filepath.Join(webRoot, s.ID, "www") {
		t.Fatalf("unexpected legacy base: %s", got)
	}
}

func TestValidateSubdomainRoot(t *testing.T) {
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "www", "public"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "file"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateSubdomainRoot(base, "www/public"); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{"../public", "www/../www", "/www", `C:\www`, "www//public", ".private", "missing", "file"} {
		if err := validateSubdomainRoot(base, root); err == nil {
			t.Errorf("accepted invalid directory %q", root)
		}
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(base, "linked")); err != nil {
		t.Skipf("creating symlinks is unavailable: %v", err)
	}
	if err := validateSubdomainRoot(base, "linked"); err == nil {
		t.Fatal("accepted an external symlink")
	}
}

func TestWebServerSelection(t *testing.T) {
	s := site{ID: "wp0123456789ab"}
	a := action{Domain: "example.test", PHP: "8.5", WebServer: "unsupported"}
	if err := configure(&s, a, nil, ""); err == nil {
		t.Fatal("an unknown web server was accepted")
	}
	if s.Engine() != "apache" {
		t.Fatal("an existing site must default to Apache")
	}
	a.WebServer = "nginx"
	if err := configure(&s, a, nil, ""); err != nil {
		t.Fatal(err)
	}
	a.WebServer = ""
	if err := configure(&s, a, nil, ""); err != nil || s.Engine() != "nginx" {
		t.Fatalf("updating aliases or restoring a site must keep its engine: %v, %s", err, s.Engine())
	}
}

func TestMixedWebConfigs(t *testing.T) {
	s := site{ID: "wp0123456789ab", Domain: "example.test", PHP: "8.5", Enabled: true, Front: true,
		Aliases: []string{"www.example.test", "pending.example.test"},
		HTTPS:   &httpsSettings{Enabled: true, Redirect: true, HTTP2: true, HSTS: true}}
	covered := []string{s.Domain, s.Aliases[0]}
	files := siteWebConfigs(s, covered, true, true)
	apache, edge := files[0], files[1]
	for _, want := range []string{"127.0.0.1:8080", "127.0.0.1:8443", "ServerName https://example.test:443", "Include /etc/webpanel/apache-proxy.conf", "FallbackResource /index.php", "AllowOverrideList DirectoryIndex Redirect RedirectMatch"} {
		if !strings.Contains(apache.content, want) {
			t.Errorf("missing internal Apache configuration %q", want)
		}
	}
	if got := strings.Count(apache.content, "IncludeOptional /etc/webpanel/apache-sites/example.test.conf\n"); got != 2 {
		t.Errorf("expected site config in both Apache vhosts, got %d includes", got)
	}
	if strings.Contains(apache.content, "`<VirtualHost *:`") || strings.Contains(apache.content, "RedirectMatch 301") {
		t.Fatal("mixed Apache config must bind only on loopback and leave HTTPS redirects to Nginx")
	}
	for _, want := range []string{"return 301 https://example.test$request_uri", "server_name pending.example.test;", "proxy_pass http://127.0.0.1:8080;", "proxy_pass https://127.0.0.1:8443;", "webpanel-acme.conf", "http2 on;", "Strict-Transport-Security"} {
		if !strings.Contains(edge.content, want) {
			t.Errorf("missing Nginx routing %q", want)
		}
	}
	s.WebServer = "nginx"
	files = siteWebConfigs(s, covered, true, false)
	if files[0].mode != 0 || files[1].mode == 0 || strings.Contains(files[1].content, "proxy_pass") || strings.Contains(files[1].content, "http2 on;") {
		t.Fatal("switching to Nginx must remove the Apache vhost and configure native FastCGI")
	}
	for _, want := range []string{"try_files $uri =404;", "fastcgi_pass unix:/run/php/" + s.ID + ".sock;", "disable_symlinks if_not_owner from=" + sitePath(s) + ";", "/index.php$is_args$args", s.ID + "-access.log"} {
		if !strings.Contains(files[1].content, want) {
			t.Errorf("missing Nginx/PHP-FPM configuration %q", want)
		}
	}
	s.HTTPS = &httpsSettings{}
	if strings.Contains(nginxSiteConfig(s, covered, true), "listen 443") {
		t.Fatal("HTTPS was enabled despite explicitly disabling it")
	}
	s.Enabled = false
	files = siteWebConfigs(s, covered, true, false)
	if files[0].mode != 0 || files[1].mode != 0 {
		t.Fatal("disabling a site must remove both virtual hosts")
	}
}

func TestNginxHTTP2Version(t *testing.T) {
	const module = " --with-http_v2_module"
	if supportsNginxHTTP2("nginx/1.24.0"+module) || supportsNginxHTTP2("nginx/1.25.0"+module) || supportsNginxHTTP2("nginx/1.26.0") ||
		!supportsNginxHTTP2("nginx/1.25.1"+module) || !supportsNginxHTTP2("nginx/1.28.0 (Ubuntu)\nconfigure arguments:"+module) {
		t.Fatal("incorrect detection of the per-server HTTP/2 directive")
	}
}
