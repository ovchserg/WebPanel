package main

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

type webRedirect struct {
	Status, Path, Target string
}

type webHeader struct {
	Name, Value string
}

type siteWebRules struct {
	Redirects []webRedirect
	Headers   []webHeader
}

var webHeaderNames = []string{
	"Cache-Control", "Content-Security-Policy", "Permissions-Policy",
	"Referrer-Policy", "X-Content-Type-Options", "X-Frame-Options", "X-Robots-Tag",
}

var webRulePath = regexp.MustCompile(`^/[a-zA-Z0-9._~/-]*$`)

func parseWebRules(redirects, headers string) (siteWebRules, error) {
	const maxLength = 4000
	var rules siteWebRules
	if len(redirects) > maxLength || len(headers) > maxLength {
		return rules, fmt.Errorf("каждое поле ограничено %d байтами", maxLength)
	}
	paths := map[string]bool{}
	for i, line := range strings.Split(redirects, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || (fields[0] != "301" && fields[0] != "302") ||
			!validRedirectPath(fields[1]) || !validRedirectTarget(fields[2]) {
			return rules, fmt.Errorf("перенаправления, строка %d: укажите 301 или 302, путь и адрес назначения", i+1)
		}
		if paths[fields[1]] {
			return rules, fmt.Errorf("перенаправления, строка %d: путь уже указан", i+1)
		}
		target, _ := url.Parse(fields[2])
		if target.Host == "" && target.Path == fields[1] {
			return rules, fmt.Errorf("перенаправления, строка %d: адрес назначения совпадает с исходным путём", i+1)
		}
		paths[fields[1]] = true
		rules.Redirects = append(rules.Redirects, webRedirect{fields[0], fields[1], fields[2]})
	}
	names := map[string]bool{}
	for i, line := range strings.Split(headers, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, value, found := strings.Cut(line, ":")
		index := slices.IndexFunc(webHeaderNames, func(allowed string) bool {
			return strings.EqualFold(allowed, strings.TrimSpace(name))
		})
		value = strings.TrimSpace(value)
		if !found || index < 0 || value == "" || strings.HasPrefix(strings.ToLower(value), "expr=") ||
			!validWebLiteral(value, "%") {
			return rules, fmt.Errorf("заголовки, строка %d: укажите разрешённое имя и текстовое значение", i+1)
		}
		name = webHeaderNames[index]
		if names[name] {
			return rules, fmt.Errorf("заголовки, строка %d: заголовок уже указан", i+1)
		}
		names[name] = true
		rules.Headers = append(rules.Headers, webHeader{name, value})
	}
	return rules, nil
}

func validRedirectPath(path string) bool {
	if !webRulePath.MatchString(path) || strings.Contains(path, "//") {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if strings.HasPrefix(part, ".") {
			return false
		}
	}
	return true
}

func validRedirectTarget(value string) bool {
	if !validWebLiteral(value, "") {
		return false
	}
	target, err := url.Parse(value)
	if err != nil || strings.ContainsFunc(target.Path, func(r rune) bool { return r < 32 || r == 127 || r == '\\' }) {
		return false
	}
	if strings.HasPrefix(value, "/") {
		return !strings.HasPrefix(value, "//") && target.Host == "" && !strings.HasPrefix(target.Path, "//")
	}
	return (target.Scheme == "http" || target.Scheme == "https") &&
		target.Hostname() != "" && target.User == nil
}

func validWebLiteral(value, extraForbidden string) bool {
	for _, char := range value {
		if char < 32 || char > 126 || strings.ContainsRune("\"\\$"+extraForbidden, char) {
			return false
		}
	}
	return true
}

func (rules siteWebRules) formText() (string, string) {
	var redirects, headers []string
	for _, rule := range rules.Redirects {
		redirects = append(redirects, rule.Status+" "+rule.Path+" "+rule.Target)
	}
	for _, rule := range rules.Headers {
		headers = append(headers, rule.Name+": "+rule.Value)
	}
	return strings.Join(redirects, "\n"), strings.Join(headers, "\n")
}

func (rules siteWebRules) directives(server string) string {
	var config strings.Builder
	for _, rule := range rules.Redirects {
		if server == "nginx" {
			location := ""
			if strings.HasPrefix(rule.Target, "/") {
				location = "absolute_redirect off; "
			}
			fmt.Fprintf(&config, "    location = %s { %sreturn %s \"%s\"; }\n", rule.Path, location, rule.Status, rule.Target)
		} else {
			fmt.Fprintf(&config, "RedirectMatch %s \"^%s$\" \"%s\"\n", rule.Status, regexp.QuoteMeta(rule.Path), rule.Target)
		}
	}
	for _, rule := range rules.Headers {
		if server == "nginx" {
			fmt.Fprintf(&config, "    proxy_hide_header %s;\n    fastcgi_hide_header %s;\n    add_header %s \"%s\" always;\n", rule.Name, rule.Name, rule.Name, rule.Value)
		} else {
			fmt.Fprintf(&config, "Header onsuccess unset %s\nHeader always set %s \"%s\"\n", rule.Name, rule.Name, rule.Value)
		}
	}
	return config.String()
}
