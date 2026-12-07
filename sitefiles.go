package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const siteFileLimit = 8 << 20

func fileComponent(name string) bool {
	return name != "" && name != "." && name != ".." && name != ".webpanel-git" &&
		!strings.HasPrefix(name, ".webpanel-upload-") && len(name) <= 255 && utf8.ValidString(name) &&
		!strings.ContainsAny(name, "/\\") && strings.IndexFunc(name, unicode.IsControl) < 0
}

func fileLocation(location string) bool {
	if location == "" {
		return true
	}
	if len(location) > 1024 {
		return false
	}
	for _, part := range strings.Split(location, "/") {
		if !fileComponent(part) {
			return false
		}
	}
	return true
}

func (w *worker) files(res http.ResponseWriter, req *http.Request) {
	query := req.URL.Query()
	id, location, name := query.Get("site"), query.Get("path"), query.Get("name")
	if !siteIDPattern.MatchString(id) || !fileLocation(location) {
		http.Error(res, "Некорректный путь", http.StatusBadRequest)
		return
	}
	operation := query.Get("op")
	var data []byte
	switch req.Method + " " + operation {
	case "GET list":
	case "GET download", "POST mkdir", "POST upload":
		if !fileComponent(name) {
			http.Error(res, "Некорректное имя файла или папки", http.StatusBadRequest)
			return
		}
	default:
		http.NotFound(res, req)
		return
	}
	sites, err := w.db.load()
	if err != nil {
		http.Error(res, "Хранилище панели недоступно", http.StatusServiceUnavailable)
		return
	}
	var selected site
	for _, s := range sites {
		if s.ID == id && s.DeletedAt == "" {
			selected = s
			break
		}
	}
	if selected.ID == "" {
		http.NotFound(res, req)
		return
	}
	if operation == "upload" {
		data, err = io.ReadAll(http.MaxBytesReader(res, req.Body, siteFileLimit))
		if err != nil {
			http.Error(res, "Файл превышает 8 МиБ или не удалось прочитать загрузку", http.StatusBadRequest)
			return
		}
	}
	ctx, cancel := context.WithTimeout(req.Context(), 9*time.Second)
	defer cancel()
	output, err := run(ctx, "timeout", []string{"--kill-after=1s", "7s", "runuser", "-u", selected.Owner(), "--",
		"/usr/bin/python3", "-I", "-c", siteFilesScript, sitePath(selected), operation, location, name,
		fmt.Sprint(siteFileLimit)}, bytes.NewReader(data), nil)
	if err != nil {
		http.Error(res, err.Error(), http.StatusBadRequest)
		return
	}
	res.Header().Set("X-Webpanel-Site", selected.Domain)
	if operation == "download" {
		res.Header().Set("Content-Type", "application/octet-stream")
	}
	_, _ = res.Write(output)
}

func parentLocation(location string) string {
	parent := path.Dir(location)
	if parent == "." {
		return ""
	}
	return parent
}

const siteFilesScript = `
import json
import os
import secrets
import stat
import sys
import unicodedata

root, operation, location, name, maximum = sys.argv[1:]
maximum = int(maximum)
os.umask(0o022)
dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

def fail(message):
    print(message, file=sys.stderr)
    sys.exit(1)

def visible(name):
    return (name != ".webpanel-git" and not name.startswith(".webpanel-upload-")
            and "\\" not in name and all(unicodedata.category(c) not in ("Cc", "Cs") for c in name))

try:
    current = os.open(root, dir_flags)
    if location:
        for component in location.split("/"):
            opened = os.open(component, dir_flags, dir_fd=current)
            os.close(current)
            current = opened

    if operation == "list":
        entries = []
        truncated = False
        with os.scandir(current) as children:
            for item in children:
                if not visible(item.name):
                    continue
                is_dir = item.is_dir(follow_symlinks=False)
                if not is_dir and not item.is_file(follow_symlinks=False):
                    continue
                if len(entries) == 500:
                    truncated = True
                    break
                entries.append({"Name": item.name, "Directory": is_dir})
        entries.sort(key=lambda item: (not item["Directory"], item["Name"].casefold(), item["Name"]))
        print(json.dumps({"Entries": entries, "Truncated": truncated}))
    elif operation == "download":
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        with os.fdopen(os.open(name, flags, dir_fd=current), "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode):
                fail("Для скачивания выберите обычный файл")
            if info.st_size > maximum:
                fail("Файл превышает 8 МиБ")
            data = source.read(maximum + 1)
            if len(data) > maximum:
                fail("Файл превышает 8 МиБ")
            sys.stdout.buffer.write(data)
    elif operation == "mkdir":
        os.mkdir(name, 0o755, dir_fd=current)
    elif operation == "upload":
        data = sys.stdin.buffer.read(maximum + 1)
        if len(data) > maximum:
            fail("Файл превышает 8 МиБ")
        temporary = ".webpanel-upload-" + secrets.token_hex(12)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        handle = os.open(temporary, flags, 0o644, dir_fd=current)
        try:
            with os.fdopen(handle, "wb") as target:
                target.write(data)
            os.link(temporary, name, src_dir_fd=current, dst_dir_fd=current, follow_symlinks=False)
        finally:
            os.unlink(temporary, dir_fd=current)
except FileExistsError:
    fail("Файл или папка с таким именем уже существует")
except FileNotFoundError:
    fail("Файл или папка не найдены")
except (OSError, ValueError):
    fail("Не удалось выполнить операцию с файлом или папкой")
`
