package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func databaseListURL(query string) string {
	query = strings.TrimSpace(query)
	if query == "" || len(query) > 256 {
		return "/databases"
	}
	return "/databases?q=" + url.QueryEscape(query)
}

func (p *panel) loadDatabases(ctx context.Context, view *page, query string) {
	view.DatabasePage = true
	if query = strings.TrimSpace(query); len(query) <= 256 {
		view.DatabaseQuery = query
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://worker/databases", nil)
	res, err := p.rpc.Do(req)
	if err != nil {
		view.Error = "Системный сервис панели недоступен"
		return
	}
	defer res.Body.Close()
	var catalog databaseInventory
	if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&catalog) != nil {
		view.Error = "Не удалось получить список баз MySQL"
		return
	}
	view.Busy, view.Notice, view.Error = catalog.Busy, catalog.Notice, catalog.Error
	view.DatabaseCount = len(catalog.Entries)
	needle := strings.ToLower(view.DatabaseQuery)
	for _, entry := range catalog.Entries {
		if strings.Contains(strings.ToLower(entry.Name+"\n"+entry.Site+"\n"+entry.User), needle) {
			view.Databases = append(view.Databases, entry)
		}
	}
}

func (d databaseEntry) SizeLabel() string { return databaseSizeLabel(d.Size) }

func (d databaseEntry) DumpLabel() string {
	return d.DumpAt.UTC().Format("02.01.2006 15:04 UTC") + " · " + databaseSizeLabel(d.DumpSize)
}

func databaseSizeLabel(size int64) string {
	value := float64(size)
	units := []string{"Б", "КиБ", "МиБ", "ГиБ", "ТиБ"}
	i := 0
	for value >= 1024 && i < len(units)-1 {
		value /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d %s", size, units[i])
	}
	return fmt.Sprintf("%.1f %s", value, units[i])
}

func (p *panel) downloadDatabaseDump(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("db")
	if !validDumpDatabase(name) {
		http.Error(w, "Некорректное имя базы", http.StatusBadRequest)
		return
	}
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://worker/database-dump?db="+url.QueryEscape(name), nil)
	for _, key := range []string{"Range", "If-Range"} {
		if value := r.Header.Get(key); value != "" {
			req.Header.Set(key, value)
		}
	}
	client := *p.rpc
	client.Timeout = time.Hour
	res, err := client.Do(req)
	if err != nil {
		http.Error(w, "Системный сервис панели недоступен", http.StatusServiceUnavailable)
		return
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusPartialContent {
		if value := res.Header.Get("Content-Range"); value != "" {
			w.Header().Set("Content-Range", value)
		}
		http.Error(w, fileError(res), res.StatusCode)
		return
	}
	for _, key := range []string{"Content-Type", "Content-Disposition", "Content-Length", "Accept-Ranges", "Content-Range", "Last-Modified", "ETag"} {
		if value := res.Header.Get(key); value != "" {
			w.Header().Set(key, value)
		}
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Hour))
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, res.Body)
}
