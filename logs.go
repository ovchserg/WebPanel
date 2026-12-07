package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
)

const logMaxBytes = 64 << 10
const logMaxLines = 100

type siteLogs struct {
	Access, Errors logExcerpt
	Message        string
}

type logExcerpt struct {
	Text, Message string
}

func (w *worker) logs(res http.ResponseWriter, req *http.Request) {
	id := req.URL.Query().Get("site")
	if !siteIDPattern.MatchString(id) {
		http.NotFound(res, req)
		return
	}
	sites, err := w.db.load()
	if err != nil {
		log.Print(err)
		http.Error(res, "Хранилище панели недоступно", http.StatusServiceUnavailable)
		return
	}
	for _, s := range sites {
		if s.ID == id && s.DeletedAt == "" {
			dir := "/var/log/apache2"
			if s.Engine() == "nginx" {
				dir = "/var/log/nginx"
			}
			_ = json.NewEncoder(res).Encode(siteLogs{
				Access: readLog(filepath.Join(dir, id+"-access.log")),
				Errors: readLog(filepath.Join(dir, id+"-error.log")),
			})
			return
		}
	}
	http.NotFound(res, req)
}

func readLog(path string) logExcerpt {
	text, err := tailLog(path)
	switch {
	case os.IsNotExist(err):
		return logExcerpt{Message: "Журнал ещё не создан"}
	case err != nil:
		log.Print(err)
		return logExcerpt{Message: "Не удалось прочитать журнал"}
	case text == "":
		return logExcerpt{Message: "В журнале пока нет записей"}
	default:
		return logExcerpt{Text: text}
	}
}

func tailLog(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("журнал %s не является обычным файлом", path)
	}
	start := max(int64(0), info.Size()-logMaxBytes)
	readFrom := max(int64(0), start-1)
	data, err := io.ReadAll(io.NewSectionReader(file, readFrom, logMaxBytes+start-readFrom))
	if err != nil {
		return "", err
	}
	if start > 0 && len(data) > 0 {
		atLineStart := data[0] == '\n'
		data = data[1:]
		if newline := bytes.IndexByte(bytes.TrimSuffix(data, []byte("\n")), '\n'); !atLineStart && newline >= 0 {
			data = data[newline+1:]
		}
	}
	data = bytes.TrimSuffix(data, []byte("\n"))
	for end, lines := len(data), 1; end > 0; lines++ {
		newline := bytes.LastIndexByte(data[:end], '\n')
		if newline < 0 {
			break
		}
		if lines == logMaxLines {
			data = data[newline+1:]
			break
		}
		end = newline
	}
	return string(bytes.ToValidUTF8(data, []byte("�"))), nil
}
