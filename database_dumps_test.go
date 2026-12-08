package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDatabaseInventory(t *testing.T) {
	dir := t.TempDir()
	const name = "архив + отчёт"
	const sql = "CREATE TABLE example (id INT);\n"
	var data bytes.Buffer
	zip := gzip.NewWriter(&data)
	if _, err := io.WriteString(zip, sql); err != nil {
		t.Fatal(err)
	}
	if err := zip.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dumpPath(dir, name), data.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	const siteID = "wp0123456789ab"
	sites := []site{{ID: siteID, Domain: "example.test", Database: true, DBName: "app_db", DBUser: "app_user"}}
	result := fmt.Sprintf("%x\tutf8mb4\t1024\n%x\tutf8mb3\t0\n%x\tutf8mb4\t16384\n", "app_db", name, "mysql")
	entries, err := parseDatabaseCatalog([]byte(result), sites, dir)
	if err != nil || len(entries) != 2 || entries[0].SiteID != siteID || entries[0].User != "app_user" || entries[0].Size != 1024 ||
		entries[1].Name != name || entries[1].SiteID != "" || entries[1].DumpAt.IsZero() || entries[1].DumpSize != int64(data.Len()) {
		t.Fatalf("unexpected catalog: %+v, %v", entries, err)
	}
	var recorded action
	digest := sha256.Sum256([]byte("test-password"))
	p := newPanel("panel.example.test", hex.EncodeToString(digest[:]), &http.Client{Transport: rpcTransport(func(r *http.Request) (*http.Response, error) {
		out := httptest.NewRecorder()
		switch r.URL.Path {
		case "/databases":
			_ = json.NewEncoder(out).Encode(databaseInventory{Entries: entries})
		case "/database-dump":
			serveDatabaseDump(out, r, dir)
		case "/":
			if r.Method != http.MethodPost {
				t.Fatal("unexpected worker request")
			}
			if err := json.NewDecoder(r.Body).Decode(&recorded); err != nil {
				t.Fatal(err)
			}
			out.WriteHeader(http.StatusAccepted)
		default:
			t.Fatal("unexpected worker request", r.URL)
		}
		return out.Result(), nil
	})})
	const origin = "https://panel.example.test"
	session := fmt.Sprintf("test-%d", time.Now().Add(time.Hour).Unix())
	cookie := &http.Cookie{Name: sessionCookie, Value: session + "." + p.mac(session)}
	get := func(path string, authenticated bool, byteRange string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, origin+path, nil)
		if authenticated {
			r.AddCookie(cookie)
		}
		r.Header.Set("Range", byteRange)
		out := httptest.NewRecorder()
		p.request(out, r)
		return out
	}
	dumpURL := "/database-dump?db=" + url.QueryEscape(name)
	for _, path := range []string{"/databases", dumpURL} {
		if status := get(path, false, "").Code; status != http.StatusSeeOther {
			t.Fatalf("anonymous request to %s returned %d", path, status)
		}
	}
	if out := get("/databases?q=app_user", true, ""); out.Code != 200 || !strings.Contains(out.Body.String(), "app_db") || strings.Contains(out.Body.String(), name) {
		t.Fatal("catalog search did not match the database user")
	}
	if out := get("/databases", true, ""); out.Code != 200 || !strings.Contains(out.Body.String(), "Скачать .sql.gz") || !strings.Contains(html.UnescapeString(out.Body.String()), name) {
		t.Fatalf("catalog did not render the existing dump (HTTP %d)", out.Code)
	}
	if out := get(dumpURL, true, ""); out.Code != 200 || out.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(out.Header().Get("Content-Disposition"), ".sql.gz") || !bytes.Equal(out.Body.Bytes(), data.Bytes()) {
		t.Fatal("download did not return the complete gzip attachment")
	}
	if out := get(dumpURL, true, "bytes=0-3"); out.Code != http.StatusPartialContent || !bytes.Equal(out.Body.Bytes(), data.Bytes()[:4]) {
		t.Fatal("download did not forward the requested byte range")
	}
	if out := get("/database-dump?db=app_db", true, ""); out.Code != http.StatusNotFound {
		t.Fatal("missing dump was downloadable")
	}
	if out := get("/database-dump?db=mysql", true, ""); out.Code != http.StatusBadRequest {
		t.Fatal("system database was accepted")
	}
	form := url.Values{"op": {"database-dump"}, "db-name": {name}, "q": {"отчёт"}}
	submit := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, origin+"/action", strings.NewReader(form.Encode()))
		r.AddCookie(cookie)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		out := httptest.NewRecorder()
		p.request(out, r)
		return out
	}
	if out := submit(); out.Code != http.StatusForbidden || recorded.Name != "" {
		t.Fatal("dump creation was accepted without a CSRF token")
	}
	form.Set("csrf", p.mac("csrf-"+session))
	if out := submit(); out.Code != http.StatusSeeOther || out.Header().Get("Location") != databaseListURL("отчёт") || recorded.Name != "database-dump" || recorded.DBName != name {
		t.Fatal("dump creation did not reach the worker or return to the catalog")
	}
	if out := get(databaseListURL("отчёт"), true, ""); !strings.Contains(out.Body.String(), "Создать удалённого пользователя") ||
		strings.Contains(out.Body.String(), "db-client-ip") {
		t.Fatal("catalog did not render the remote user form without a client IP field")
	}
	recorded = action{}
	form.Set("op", "database-remote-user")
	form.Set("new-db-user", "remote_user")
	form.Set("db-password", "test-password")
	form.Del("csrf")
	if out := submit(); out.Code != http.StatusForbidden || recorded.Name != "" {
		t.Fatal("remote user creation was accepted without a CSRF token")
	}
	form.Set("csrf", p.mac("csrf-"+session))
	if out := submit(); out.Code != http.StatusSeeOther || out.Header().Get("Location") != databaseListURL("отчёт") ||
		recorded.Name != "database-remote-user" || recorded.DBName != name || recorded.NewDBUser != "remote_user" ||
		recorded.DBPassword != "test-password" {
		t.Fatal("remote user creation did not reach the worker or return to the filtered catalog")
	}
}
