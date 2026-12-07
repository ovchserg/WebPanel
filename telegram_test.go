package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBackupNotification(t *testing.T) {
	for _, probe := range []struct {
		previous, failed bool
		want             string
	}{
		{false, false, ""},
		{true, false, "снова выполнено успешно"},
		{false, true, "сбой задачи"},
		{true, true, "сбой задачи"},
	} {
		got := backupNotification("panel.example", "site.example", probe.previous, probe.failed)
		if probe.want == "" {
			if got != "" {
				t.Fatalf("ordinary success sent a notification: %q", got)
			}
		} else if !strings.Contains(got, probe.want) || !strings.Contains(got, "panel.example\nsite.example") {
			t.Fatalf("unexpected notification: %q", got)
		}
	}
}

func TestSendTelegram(t *testing.T) {
	config := telegramConfig{Token: "123:test_secret", ChatID: -1001234567890}
	const message = "Копия для site.example"
	for _, probe := range []struct {
		name   string
		status int
		body   string
	}{
		{"accepted", http.StatusOK, `{"ok":true}`},
		{"rejected", http.StatusOK, `{"ok":false}`},
		{"unavailable", http.StatusBadGateway, "123:test_secret"},
	} {
		t.Run(probe.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/bot123:test_secret/sendMessage" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
				if err := r.ParseForm(); err != nil || r.Form.Get("chat_id") != "-1001234567890" || r.Form.Get("text") != message {
					t.Errorf("unexpected form: %v (%v)", r.Form, err)
				}
				w.WriteHeader(probe.status)
				_, _ = w.Write([]byte(probe.body))
			}))
			defer server.Close()

			err := sendTelegram(context.Background(), server.Client(), server.URL, config, message)
			if (err == nil) != (probe.name == "accepted") || err != nil && strings.Contains(err.Error(), config.Token) {
				t.Fatalf("unexpected or unsafe result: %v", err)
			}
		})
	}

	// A transport error can include the bot token in the URL.
	client := &http.Client{Transport: rpcTransport(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New(r.URL.String())
	})}
	if err := sendTelegram(context.Background(), client, "https://api.example", config, message); err == nil || strings.Contains(err.Error(), config.Token) {
		t.Fatalf("unexpected or unsafe transport result: %v", err)
	}
}
