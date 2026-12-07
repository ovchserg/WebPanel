package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestFileLocations(t *testing.T) {
	for _, location := range []string{"", "public", "папка/файлы сайта", ".well-known/acme-challenge"} {
		if !fileLocation(location) {
			t.Fatalf("rejected %q", location)
		}
	}
	for _, location := range []string{"/etc", "public/..", "a//b", "a/", "a\\b", "a\x00b", "x\ny", ".webpanel-git/release", ".webpanel-upload-temp", strings.Repeat("a", 256)} {
		if fileLocation(location) {
			t.Fatalf("accepted %q", location)
		}
	}
}

func TestFileManagerRequests(t *testing.T) {
	const site = "wp0123456789ab"
	const origin = "https://panel.example.test"
	const uploadData = "содержимое файла"
	const filename = "заметка.txt"
	location := "папка сайта"
	calls := []string{}
	digest := sha256.Sum256([]byte("test-password"))
	panel := newPanel("panel.example.test", hex.EncodeToString(digest[:]), &http.Client{Transport: rpcTransport(func(r *http.Request) (*http.Response, error) {
		query := r.URL.Query()
		if r.URL.Path != "/files" || query.Get("site") != site || query.Get("path") != location {
			t.Fatalf("wrong RPC target: %s", r.URL)
		}
		op := query.Get("op")
		calls = append(calls, op)
		content := ""
		switch op {
		case "list":
			content = `{"Entries":[{"Name":"подпапка","Directory":true},{"Name":"<note>.txt"}]}`
		case "download":
			if query.Get("name") != filename {
				t.Fatal("wrong download filename")
			}
			content = uploadData
		case "mkdir":
			if r.Method != "POST" || query.Get("name") != "новая папка" {
				t.Fatal("wrong mkdir request")
			}
		case "upload":
			body, err := io.ReadAll(r.Body)
			if err != nil || r.Method != "POST" || query.Get("name") != filename || string(body) != uploadData {
				t.Fatalf("wrong upload: %s, %v", r.URL, err)
			}
		default:
			t.Fatalf("unknown RPC operation: %s", op)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"X-Webpanel-Site": {"example.test"}}, Body: io.NopCloser(strings.NewReader(content))}, nil
	})})
	session := fmt.Sprintf("test-%d", time.Now().Add(time.Hour).Unix())
	cookie := &http.Cookie{Name: sessionCookie, Value: session + "." + panel.mac(session)}
	csrf := panel.mac("csrf-" + session)
	call := func(method, target, contentType string, body io.Reader, signedIn bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, origin+target, body)
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", contentType)
		if signedIn {
			r.AddCookie(cookie)
		}
		response := httptest.NewRecorder()
		panel.request(response, r)
		return response
	}

	base := fileURL(site, location, "")
	if response := call("GET", base, "", nil, false); response.Code != 303 || len(calls) != 0 {
		t.Fatal("unauthenticated request reached worker")
	}
	response := call("GET", base, "", nil, true)
	if body := response.Body.String(); response.Code != 200 || !strings.Contains(body, "example.test") ||
		!strings.Contains(body, "&lt;note&gt;.txt") || !strings.Contains(body, "&amp;op=upload") {
		t.Fatalf("file view did not render expected controls: %d %s", response.Code, body)
	}
	dl := call("GET", fileURL(site, location, filename), "", nil, true)
	disposition, params, err := mime.ParseMediaType(dl.Header().Get("Content-Disposition"))
	if err != nil || dl.Code != 200 || disposition != "attachment" || params["filename"] != filename || dl.Body.String() != uploadData {
		t.Fatal("file was not sent as an attachment")
	}
	mkdir := func(token string) *httptest.ResponseRecorder {
		form := url.Values{"csrf": {token}, "name": {"новая папка"}}
		return call("POST", base+"&op=mkdir", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()), true)
	}
	if response := mkdir("invalid"); response.Code != 403 || len(calls) != 2 {
		t.Fatal("missing CSRF protection")
	}
	if response := mkdir(csrf); response.Code != 303 {
		t.Fatalf("mkdir failed: %d", response.Code)
	}
	var form bytes.Buffer
	writer := multipart.NewWriter(&form)
	if err := writer.WriteField("csrf", csrf); err != nil {
		t.Fatal(err)
	}
	part, err := writer.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(part, uploadData); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if response := call("POST", base+"&op=upload", writer.FormDataContentType(), &form, true); response.Code != 303 {
		t.Fatalf("upload failed: %d %s", response.Code, response.Body.String())
	}
	if got := strings.Join(calls, ","); got != "list,download,mkdir,upload" {
		t.Fatalf("unexpected calls: %s", got)
	}
}
