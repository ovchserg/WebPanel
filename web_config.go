package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"time"
)

type webConfigView struct {
	Servers []webConfigServer
	Message string
}

type webConfigServer struct {
	Server, Label, Path, Content, LegacyPath, LegacyContent string
	Redirects, Headers, Directives, Revision, Message       string
	LegacyMessage                                           string
}

type webConfigJob struct {
	Created       time.Time `json:"-"`
	Done          bool
	Notice, Error string
}

var webConfigJobPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

func siteWebConfigPath(id, server string) string {
	dir := "/etc/apache2/sites-enabled"
	if server == "nginx" {
		dir = "/etc/nginx/conf.d"
	}
	return dir + "/50-webpanel-" + id + ".conf"
}

func siteApacheIncludePath(domain string) string {
	return settings + "/apache-sites/" + domain + ".conf"
}

func siteWebServers(s site, mixed bool) []string {
	if !mixed {
		if s.Engine() == "apache" {
			return []string{"apache"}
		}
		return nil
	}
	if s.Engine() == "apache" {
		return []string{"nginx", "apache"}
	}
	return []string{"nginx"}
}

func readSiteConfigFile(path string) (content string, exists bool, err error) {
	const maxConfigSize = 256 << 10
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if !info.Mode().IsRegular() {
		return "", false, fmt.Errorf("ожидался обычный файл")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", false, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxConfigSize+1))
	if err != nil {
		return "", false, err
	}
	if len(data) > maxConfigSize {
		return "", false, fmt.Errorf("файл слишком большой для просмотра")
	}
	return string(data), true, nil
}

func readSiteWebConfig(s site, server string) webConfigServer {
	view := webConfigServer{Server: server, Label: "Apache"}
	if server == "nginx" {
		view.Label = "Nginx"
	}
	if !siteIDPattern.MatchString(s.ID) {
		view.Message = "Некорректный идентификатор сайта"
		return view
	}
	rules := s.WebRules[server]
	view.Redirects, view.Headers = rules.formText()
	view.Directives = rules.directives(server)
	view.Path = siteWebConfigPath(s.ID, server)
	if !s.Enabled {
		view.Message = "Включите сайт, чтобы просмотреть и применить конфигурацию."
		return view
	}
	content, exists, err := readSiteConfigFile(view.Path)
	if err != nil {
		view.Message = "Не удалось прочитать конфиг: " + err.Error()
		return view
	}
	if !exists {
		view.Message = "Файл конфигурации сайта отсутствует."
		return view
	}
	view.Content = content
	var legacyExists bool
	if server == "apache" {
		if name, err := domain(s.Domain); err == nil && name == s.Domain {
			path := siteApacheIncludePath(name)
			legacy, found, err := readSiteConfigFile(path)
			if err != nil {
				view.LegacyMessage = "Не удалось показать подключаемый файл Apache: " + err.Error()
			}
			if found {
				view.LegacyPath, view.LegacyContent, legacyExists = path, legacy, true
			}
		}
	}
	revision, _ := json.Marshal([]any{view.Content, legacyExists, view.LegacyContent, view.LegacyMessage, rules})
	digest := sha256.Sum256(revision)
	view.Revision = hex.EncodeToString(digest[:])
	return view
}

func (w *worker) siteWebConfig(res http.ResponseWriter, req *http.Request) {
	id := req.URL.Query().Get("site")
	if !siteIDPattern.MatchString(id) {
		http.NotFound(res, req)
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.busy != "" {
		http.Error(res, "Дождитесь завершения текущей операции", http.StatusConflict)
		return
	}
	sites, err := w.db.load()
	if err != nil {
		http.Error(res, "Хранилище панели недоступно", http.StatusServiceUnavailable)
		return
	}
	for _, s := range sites {
		if s.ID == id && s.DeletedAt == "" {
			var view webConfigView
			for _, server := range siteWebServers(s, mixedWebServers()) {
				view.Servers = append(view.Servers, readSiteWebConfig(s, server))
			}
			if len(view.Servers) == 0 {
				view.Message = "Для сайта недоступен настроенный веб-сервер."
			}
			_ = json.NewEncoder(res).Encode(view)
			return
		}
	}
	http.NotFound(res, req)
}

func (w *worker) webConfigResult(res http.ResponseWriter, req *http.Request) {
	w.mu.Lock()
	job, ok := w.webConfigJobs[req.URL.Query().Get("job")]
	w.mu.Unlock()
	if !ok {
		http.Error(res, "Результат операции недоступен. Обновите конфигурацию сайта.", http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(res).Encode(job)
}

func (w *worker) rememberWebConfigJob(id string) {
	now := time.Now()
	oldest := id
	oldestTime := now
	for key, job := range w.webConfigJobs {
		if now.Sub(job.Created) > 15*time.Minute {
			delete(w.webConfigJobs, key)
		} else if job.Created.Before(oldestTime) {
			oldest, oldestTime = key, job.Created
		}
	}
	if len(w.webConfigJobs) >= 128 {
		delete(w.webConfigJobs, oldest)
	}
	if w.webConfigJobs == nil {
		w.webConfigJobs = make(map[string]webConfigJob)
	}
	w.webConfigJobs[id] = webConfigJob{Created: now}
}

func saveSiteWebRules(s *site, a action, commit func() error) (string, error) {
	mixed := mixedWebServers()
	if !siteIDPattern.MatchString(a.ID) || !s.Enabled || s.DeletedAt != "" ||
		!slices.Contains(siteWebServers(*s, mixed), a.WebServer) {
		return "", fmt.Errorf("веб-сервер для этого сайта недоступен")
	}
	view := readSiteWebConfig(*s, a.WebServer)
	if view.Message != "" {
		return "", fmt.Errorf("%s", view.Message)
	}
	if view.Revision == "" || view.Revision != a.WebRevision {
		return "", fmt.Errorf("конфигурация изменилась. Откройте свежую версию перед сохранением")
	}
	rules, err := parseWebRules(a.WebRedirects, a.WebHeaders)
	if err != nil {
		return "", err
	}
	if s.WebRules == nil {
		s.WebRules = make(map[string]siteWebRules)
	}
	if len(rules.Redirects) == 0 && len(rules.Headers) == 0 {
		delete(s.WebRules, a.WebServer)
	} else {
		s.WebRules[a.WebServer] = rules
	}
	cert := readCertificate(s.tlsPath("fullchain.pem"))
	unit := "apache2.service"
	if a.WebServer == "nginx" {
		unit = "nginx.service"
	}
	for _, file := range siteWebConfigs(*s, certificateNames(cert, names(*s)), mixed, a.WebServer == "nginx" && nginxHTTP2()) {
		if file.path == view.Path && file.mode != 0 {
			err := withPendingSiteConfiguration(s.ID, func() error {
				return changeConfiguration([]configFile{file}, func() error {
					_, err := manageService(unit, "reload", false)
					return err
				}, commit)
			})
			if err != nil {
				return "", err
			}
			return view.Label + " · конфигурация проверена и применена", nil
		}
	}
	return "", fmt.Errorf("конфигурация веб-сервера недоступна")
}
