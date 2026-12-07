package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

const webConfigResponseLimit = 5 << 20

func (p *panel) loadSiteWebConfig(ctx context.Context, id string) webConfigView {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://worker/site-web-config?site="+id, nil)
	res, err := p.rpc.Do(req)
	if err != nil {
		return webConfigView{Message: "Системный сервис панели недоступен"}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(res.Body, 1500))
		return webConfigView{Message: strings.TrimSpace(string(data))}
	}
	var view webConfigView
	if err := json.NewDecoder(io.LimitReader(res.Body, webConfigResponseLimit)).Decode(&view); err != nil {
		view.Message = "Не удалось получить конфигурацию сайта"
	}
	return view
}

func (p *panel) webConfigAction(w http.ResponseWriter, r *http.Request) {
	f := r.PostForm
	a := action{
		Name: "site-web-config", ID: f.Get("site"), WebServer: f.Get("web-server"),
		WebRedirects: f.Get("redirects"), WebHeaders: f.Get("headers"), WebRevision: f.Get("revision"),
	}
	if !siteIDPattern.MatchString(a.ID) || (a.WebServer != "nginx" && a.WebServer != "apache") {
		http.Error(w, "Некорректный сайт или веб-сервер", http.StatusBadRequest)
		return
	}
	rules, err := parseWebRules(a.WebRedirects, a.WebHeaders)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if f.Get("op") == "site-web-config-preview" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"Directives": rules.directives(a.WebServer)})
		return
	}
	a.WebConfigJob = token(16)
	var data bytes.Buffer
	encoder := json.NewEncoder(&data)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(a)
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://worker/", &data)
	res, err := p.rpc.Do(req)
	if err != nil {
		http.Error(w, "Не удалось получить ответ о запуске. Обновите конфигурацию перед повторной попыткой.", http.StatusServiceUnavailable)
		return
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusAccepted {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 1500))
		http.Error(w, strings.TrimSpace(string(body)), res.StatusCode)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]string{"Job": a.WebConfigJob})
}

func (p *panel) serveWebConfigResult(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("job")
	if !webConfigJobPattern.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://worker/site-web-config-result?job="+id, nil)
	res, err := p.rpc.Do(req)
	if err != nil {
		http.Error(w, "Системный сервис панели недоступен", http.StatusServiceUnavailable)
		return
	}
	defer res.Body.Close()
	w.Header().Set("Content-Type", res.Header.Get("Content-Type"))
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(res.Body, 8192))
}
