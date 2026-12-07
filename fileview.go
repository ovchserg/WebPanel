package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/json"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
)

type fileEntry struct {
	Name, Link string
	Directory  bool
}

type fileDirectory struct {
	Entries   []fileEntry
	Truncated bool
}

type filePage struct {
	fileDirectory
	Site, Domain, Location, URL, Parent, Token, Error string
	PanelAddress                                      string
	PHPMyAdmin                                        bool
}

func (p *panel) files(w http.ResponseWriter, r *http.Request) {
	session := p.session(r)
	if session == "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	params := r.URL.Query()
	id, location := params.Get("site"), params.Get("path")
	if !siteIDPattern.MatchString(id) || !fileLocation(location) {
		http.Error(w, "Некорректный путь", http.StatusBadRequest)
		return
	}
	view := filePage{
		Site: id, Token: p.mac("csrf-" + session), Location: location,
		URL: fileURL(id, location, ""), Parent: fileURL(id, parentLocation(location), ""),
		PanelAddress: r.Host, PHPMyAdmin: p.phpMyAdmin != nil,
	}
	switch r.Method {
	case http.MethodGet:
		if name := params.Get("download"); name != "" {
			p.downloadFile(w, r, id, location, name)
			return
		}
	case http.MethodPost:
		if p.changeFiles(w, r, &view) {
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	res, err := p.fileRequest(r.Context(), "GET", "list", id, location, "", nil)
	if err != nil {
		http.Error(w, "Системный сервис панели недоступен", http.StatusServiceUnavailable)
		return
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		http.Error(w, fileError(res), res.StatusCode)
		return
	}
	view.Domain = res.Header.Get("X-Webpanel-Site")
	if err := json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&view.fileDirectory); err != nil {
		http.Error(w, "Не удалось получить список файлов", http.StatusBadGateway)
		return
	}
	for i := range view.Entries {
		entry := &view.Entries[i]
		if entry.Directory {
			entry.Link = fileURL(id, path.Join(location, entry.Name), "")
		} else {
			entry.Link = fileURL(id, location, entry.Name)
		}
	}
	var html bytes.Buffer
	if err := p.forms.ExecuteTemplate(&html, "files.html", view); err != nil {
		log.Print(err)
		http.Error(w, "Не удалось открыть файловый менеджер", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if view.Error != "" {
		w.WriteHeader(http.StatusBadRequest)
	}
	_, _ = html.WriteTo(w)
}

func (p *panel) changeFiles(w http.ResponseWriter, r *http.Request, view *filePage) bool {
	operation := r.URL.Query().Get("op")
	var name string
	var body io.Reader
	if operation == "upload" {
		const formLimit = siteFileLimit + (32 << 10)
		r.Body = http.MaxBytesReader(w, r.Body, formLimit)
		if err := r.ParseMultipartForm(formLimit); err != nil {
			view.Error = "Не удалось прочитать форму загрузки. Максимальный размер файла — 8 МиБ."
			return false
		}
		defer r.MultipartForm.RemoveAll()
	} else if operation == "mkdir" {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := r.ParseForm(); err != nil {
			view.Error = "Не удалось прочитать форму создания папки"
			return false
		}
		name = r.PostForm.Get("name")
	} else {
		http.NotFound(w, r)
		return true
	}
	if !hmac.Equal([]byte(view.Token), []byte(r.PostForm.Get("csrf"))) {
		http.Error(w, "Сессия истекла. Войдите снова.", http.StatusForbidden)
		return true
	}
	if operation == "upload" {
		file, header, err := r.FormFile("file")
		if err != nil || header.Size > siteFileLimit {
			if file != nil {
				_ = file.Close()
			}
			view.Error = "Выберите файл размером до 8 МиБ"
			return false
		}
		defer file.Close()
		body, name = file, header.Filename
	}
	if !fileComponent(name) {
		view.Error = "Некорректное имя файла или папки"
		return false
	}
	res, err := p.fileRequest(r.Context(), "POST", operation, view.Site, view.Location, name, body)
	if err != nil {
		view.Error = "Системный сервис панели недоступен"
		return false
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		view.Error = fileError(res)
		return false
	}
	http.Redirect(w, r, view.URL, http.StatusSeeOther)
	return true
}

func (p *panel) downloadFile(w http.ResponseWriter, r *http.Request, id, location, name string) {
	if !fileComponent(name) {
		http.Error(w, "Некорректное имя файла", http.StatusBadRequest)
		return
	}
	res, err := p.fileRequest(r.Context(), "GET", "download", id, location, name, nil)
	if err != nil {
		http.Error(w, "Системный сервис панели недоступен", http.StatusServiceUnavailable)
		return
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		http.Error(w, fileError(res), res.StatusCode)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	_, _ = io.Copy(w, io.LimitReader(res.Body, siteFileLimit))
}

func fileURL(id, location, download string) string {
	query := url.Values{"site": {id}, "path": {location}}
	if download != "" {
		query.Set("download", download)
	}
	return "/files?" + query.Encode()
}

func (p *panel) fileRequest(ctx context.Context, method, operation, id, location, name string, body io.Reader) (*http.Response, error) {
	query := url.Values{"op": {operation}, "site": {id}, "path": {location}, "name": {name}}
	req, err := http.NewRequestWithContext(ctx, method, "http://worker/files?"+query.Encode(), body)
	if err != nil {
		return nil, err
	}
	return p.rpc.Do(req)
}

func fileError(res *http.Response) string {
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1500))
	return strings.TrimSpace(string(data))
}
