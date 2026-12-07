package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var telegramTokenPattern = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)

type telegramConfig struct {
	Token  string `json:"token"`
	ChatID int64  `json:"chat_id"`
}

func backupNotification(panelDomain, siteDomain string, previousFailure, failed bool) string {
	switch {
	case failed:
		return fmt.Sprintf("Webpanel %s\n%s: сбой задачи резервного копирования MySQL. Подробности в панели.", panelDomain, siteDomain)
	case previousFailure:
		return fmt.Sprintf("Webpanel %s\n%s: резервное копирование MySQL снова выполнено успешно.", panelDomain, siteDomain)
	default:
		return ""
	}
}

func notifyTelegram(message string) {
	if message == "" {
		return
	}
	data, err := os.ReadFile(filepath.Join(settings, "telegram.json"))
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		log.Printf("Telegram: не удалось прочитать telegram.json: %v", err)
		return
	}
	var config telegramConfig
	if json.Unmarshal(data, &config) != nil || !telegramTokenPattern.MatchString(config.Token) || config.ChatID == 0 {
		log.Print("Telegram: проверьте token и числовой chat_id в telegram.json")
		return
	}
	client := &http.Client{CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if err := sendTelegram(ctx, client, "https://api.telegram.org", config, message); err != nil {
		log.Printf("Telegram: %v", err)
	}
}

func sendTelegram(ctx context.Context, client *http.Client, endpoint string, config telegramConfig, message string) error {
	body := url.Values{"chat_id": {strconv.FormatInt(config.ChatID, 10)}, "text": {message}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/bot"+config.Token+"/sendMessage", strings.NewReader(body.Encode()))
	if err != nil {
		return fmt.Errorf("не удалось сформировать запрос")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := client.Do(req)
	if err != nil {
		// HTTP errors can contain the complete URL, including the bot token.
		return fmt.Errorf("не удалось связаться с Bot API")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("Bot API вернул HTTP %d", res.StatusCode)
	}
	var result struct{ OK bool }
	if json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&result) != nil || !result.OK {
		return fmt.Errorf("Bot API не подтвердил отправку")
	}
	return nil
}
