package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type siteHostGroup struct {
	port          int
	hosts         []string
	redirect      bool
	subdomainRoot string
}

func siteHostGroups(s site, covered []string) []siteHostGroup {
	options := s.HTTPSSettings()
	if !options.Enabled {
		covered = nil
	}
	var groups []siteHostGroup
	if len(covered) > 0 {
		if options.Redirect {
			groups = append(groups, siteHostGroup{port: 80, hosts: covered, redirect: true})
		}
		groups = append(groups, siteHostGroup{port: 443, hosts: covered})
	}
	var plain []string
	for _, name := range names(s) {
		if !options.Redirect || !slices.Contains(covered, name) {
			plain = append(plain, name)
		}
	}
	if len(plain) > 0 {
		groups = append(groups, siteHostGroup{port: 80, hosts: plain})
	}
	if len(s.SubdomainRoots) == 0 {
		return groups
	}
	var split []siteHostGroup
	for _, group := range groups {
		var defaults []string
		var custom []siteHostGroup
		for _, host := range group.hosts {
			if root := s.SubdomainRoots[host]; root != "" {
				custom = append(custom, siteHostGroup{port: group.port, hosts: []string{host}, redirect: group.redirect, subdomainRoot: root})
			} else {
				defaults = append(defaults, host)
			}
		}
		if len(defaults) > 0 {
			group.hosts = defaults
			split = append(split, group)
		}
		split = append(split, custom...)
	}
	return split
}

func mixedWebServers() bool {
	_, err := os.Stat(filepath.Join(settings, "nginx"))
	return err == nil
}

func validateWebServer(engine string) error {
	if engine == "nginx" && !mixedWebServers() {
		return fmt.Errorf("выбор Nginx доступен в установке Webpanel с Nginx")
	}
	return nil
}

var nginxVersion = regexp.MustCompile(`nginx/(\d+)\.(\d+)\.(\d+)`)

func supportsNginxHTTP2(version string) bool {
	parts := nginxVersion.FindStringSubmatch(version)
	if len(parts) == 0 || !slices.Contains(strings.Fields(version), "--with-http_v2_module") {
		return false
	}
	major, _ := strconv.Atoi(parts[1])
	minor, _ := strconv.Atoi(parts[2])
	patch, _ := strconv.Atoi(parts[3])
	return major > 1 || major == 1 && (minor > 25 || minor == 25 && patch >= 1)
}

func nginxHTTP2() bool {
	output, err := exec.Command("nginx", "-V").CombinedOutput()
	return err == nil && supportsNginxHTTP2(string(output))
}

func siteHTTPSCapabilities(mixed bool) (hsts, http2 bool) {
	if mixed {
		return true, nginxHTTP2()
	}
	return apacheModuleEnabled("headers"), apacheModuleEnabled("http2")
}

func siteWebConfigs(s site, covered []string, mixed, http2 bool) []configFile {
	apache := configFile{path: siteWebConfigPath(s.ID, "apache")}
	if s.Enabled && s.Engine() == "apache" {
		apache.content, apache.mode = apacheSiteConfig(s, covered, mixed), 0644
	}
	files := []configFile{apache}
	if mixed {
		nginx := configFile{path: siteWebConfigPath(s.ID, "nginx")}
		if s.Enabled {
			nginx.content, nginx.mode = nginxSiteConfig(s, covered, http2), 0644
		}
		files = append(files, nginx)
	}
	return files
}

func nginxSiteConfig(s site, covered []string, http2 bool) string {
	var config strings.Builder
	directives := s.WebRules["nginx"].directives("nginx")
	for _, group := range siteHostGroups(s, covered) {
		secure := group.port == 443
		listen := "80"
		if secure {
			listen = "443 ssl"
		}
		fmt.Fprintf(&config, "server {\n    listen %s;\n    listen [::]:%s;\n    server_name %s;\n", listen, listen, strings.Join(group.hosts, " "))
		config.WriteString("    include /etc/nginx/snippets/webpanel-acme.conf;\n")
		if secure {
			fmt.Fprintf(&config, "    ssl_certificate %s;\n    ssl_certificate_key %s;\n", s.tlsPath("fullchain.pem"), s.tlsPath("privkey.pem"))
			if http2 && s.HTTPSSettings().HTTP2 {
				config.WriteString("    http2 on;\n")
			}
			if s.HTTPSSettings().HSTS {
				config.WriteString("    proxy_hide_header Strict-Transport-Security;\n    fastcgi_hide_header Strict-Transport-Security;\n    add_header Strict-Transport-Security \"max-age=86400\" always;\n")
			}
		}
		if s.Engine() == "nginx" {
			fmt.Fprintf(&config, "    access_log /var/log/nginx/%s-access.log;\n    error_log /var/log/nginx/%s-error.log;\n", s.ID, s.ID)
		}
		if !group.redirect && group.subdomainRoot == "" {
			config.WriteString(directives)
		}
		switch {
		case group.redirect:
			fmt.Fprintf(&config, "    location / { return 301 https://%s$request_uri; }\n", group.hosts[0])
		case s.Engine() == "apache":
			upstream := "http://127.0.0.1:8080"
			if secure {
				upstream = "https://127.0.0.1:8443"
			}
			fmt.Fprintf(&config, `    client_max_body_size 1g;
    location / {
        include /etc/nginx/snippets/webpanel-apache.conf;
        proxy_pass %s;
    }
`, upstream)
		default:
			writeNginxPHP(&config, s, group.subdomainRoot)
		}
		config.WriteString("}\n")
	}
	return config.String()
}

func writeNginxPHP(config *strings.Builder, s site, subdomainRoot string) {
	base := subdomainBase(s)
	root := filepath.Join(sitePath(s), filepath.FromSlash(s.Root))
	symlinks := "if_not_owner"
	if subdomainRoot != "" {
		root = filepath.Join(base, filepath.FromSlash(subdomainRoot))
		symlinks = "on"
	}
	fallback := "=404"
	if s.Front {
		fallback = "/index.php$is_args$args"
	}
	fmt.Fprintf(config, `    root "%s";
    disable_symlinks %s from=%s;
    client_max_body_size 1g;
    index index.php index.html;
    location ~ /\. { deny all; }
    location / { try_files $uri $uri/ %s; }
    location ~* \.php/ { return 404; }
    location ~* \.php$ {
        try_files $uri =404;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_pass unix:/run/php/%s.sock;
    }
`, root, symlinks, base, fallback, s.ID)
}
