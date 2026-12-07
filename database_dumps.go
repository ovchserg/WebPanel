package main

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const databaseCatalogSQL = `SELECT HEX(s.SCHEMA_NAME), s.DEFAULT_CHARACTER_SET_NAME,
    COALESCE(SUM(t.DATA_LENGTH + t.INDEX_LENGTH), 0)
FROM information_schema.SCHEMATA AS s
LEFT JOIN information_schema.TABLES AS t ON BINARY t.TABLE_SCHEMA = BINARY s.SCHEMA_NAME
WHERE LOWER(s.SCHEMA_NAME) NOT IN ('information_schema', 'mysql', 'performance_schema', 'sys', 'ndbinfo')
GROUP BY HEX(s.SCHEMA_NAME), s.DEFAULT_CHARACTER_SET_NAME ORDER BY MIN(s.SCHEMA_NAME), HEX(s.SCHEMA_NAME);`

type databaseEntry struct {
	Name, Charset, Site, SiteID, User string
	Size, DumpSize                    int64
	DumpAt                            time.Time
}

type databaseInventory struct {
	Entries             []databaseEntry
	Busy, Notice, Error string
}

func validDumpDatabase(name string) bool {
	switch strings.ToLower(name) {
	case "", "mysql", "information_schema", "performance_schema", "sys", "ndbinfo":
		return false
	}
	return utf8.ValidString(name) && utf8.RuneCountInString(name) <= 64 && !strings.ContainsAny(name, `/\`) && !strings.ContainsFunc(name, unicode.IsControl)
}

func dumpPath(dir, name string) string {
	return filepath.Join(dir, fmt.Sprintf("%x.sql.gz", sha256.Sum256([]byte(name))))
}

func parseDatabaseCatalog(output []byte, sites []site, dir string) ([]databaseEntry, error) {
	byDatabase := make(map[string]site)
	for _, s := range sites {
		if s.Database {
			byDatabase[s.DatabaseName()] = s
			if s.LastRestore != "" {
				byDatabase[s.LastRestore] = s
			}
		}
	}
	var entries []databaseEntry
	for _, line := range strings.Split(strings.TrimRight(string(output), "\r\n"), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Split(strings.TrimSuffix(line, "\r"), "\t")
		if len(fields) != 3 {
			return nil, fmt.Errorf("не удалось прочитать список баз MySQL")
		}
		name, nameErr := hex.DecodeString(fields[0])
		size, sizeErr := strconv.ParseInt(fields[2], 10, 64)
		if nameErr != nil || sizeErr != nil || size < 0 {
			return nil, fmt.Errorf("не удалось прочитать список баз MySQL")
		}
		entry := databaseEntry{Name: string(name), Charset: fields[1], Size: size}
		if !validDumpDatabase(entry.Name) {
			continue
		}
		if s, ok := byDatabase[entry.Name]; ok {
			entry.Site, entry.User = s.Domain, s.DatabaseUser()
			if s.DeletedAt == "" {
				entry.SiteID = s.ID
			}
		}
		if file, err := os.Stat(dumpPath(dir, entry.Name)); err == nil && file.Mode().IsRegular() {
			entry.DumpAt, entry.DumpSize = file.ModTime(), file.Size()
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func (w *worker) databaseCatalog(res http.ResponseWriter, req *http.Request) {
	w.mu.Lock()
	view := databaseInventory{Busy: w.busy, Notice: w.notice, Error: w.failure}
	w.mu.Unlock()
	sites, err := w.db.load()
	if err == nil {
		var output []byte
		ctx, cancel := context.WithTimeout(req.Context(), 8*time.Second)
		defer cancel()
		output, err = run(ctx, "mysql", []string{"--protocol=socket", "--batch", "--skip-column-names"}, strings.NewReader(databaseCatalogSQL), nil)
		if err == nil {
			view.Entries, err = parseDatabaseCatalog(output, sites, filepath.Join(dataDir, "database-dumps"))
		}
	}
	if err != nil {
		view.Error = "Не удалось получить список баз MySQL: " + err.Error()
	}
	_ = json.NewEncoder(res).Encode(view)
}

func dumpDatabaseSQL(ctx context.Context, name string, output io.Writer) error {
	zip := gzip.NewWriter(output)
	_, err := run(ctx, "mysqldump", []string{"--protocol=socket", "--single-transaction", "--quick", "--no-tablespaces", "--set-gtid-purged=OFF", "--routines", "--events", "--hex-blob", "--", name}, nil, zip)
	return errors.Join(err, zip.Close())
}

func createDatabaseDump(name string) (string, error) {
	if !validDumpDatabase(name) {
		return "", fmt.Errorf("укажите пользовательскую базу MySQL")
	}
	query := "SELECT 1 FROM information_schema.SCHEMATA WHERE BINARY SCHEMA_NAME = 0x" + hex.EncodeToString([]byte(name)) + ";"
	result, err := mysqlOutput(query)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(string(result)) != "1" {
		return "", fmt.Errorf("база MySQL не найдена")
	}
	dir := filepath.Join(dataDir, "database-dumps")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	file, err := os.CreateTemp(dir, ".pending-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(file.Name())
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	err = dumpDatabaseSQL(ctx, name, file)
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return "", err
	}
	if err := os.Rename(file.Name(), dumpPath(dir, name)); err != nil {
		return "", err
	}
	return "Дамп базы «" + name + "» готов к скачиванию", nil
}

func serveDatabaseDump(res http.ResponseWriter, req *http.Request, dir string) {
	name := req.URL.Query().Get("db")
	if !validDumpDatabase(name) {
		http.Error(res, "Некорректное имя базы", http.StatusBadRequest)
		return
	}
	file, err := os.Open(dumpPath(dir, name))
	if err != nil {
		if os.IsNotExist(err) {
			http.Error(res, "Сначала создайте дамп базы", http.StatusNotFound)
		} else {
			http.Error(res, "Не удалось открыть дамп", http.StatusInternalServerError)
		}
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		http.Error(res, "Не удалось открыть дамп", http.StatusInternalServerError)
		return
	}
	filename := name + "-" + info.ModTime().UTC().Format("20060102T150405Z") + ".sql.gz"
	res.Header().Set("Cache-Control", "no-store")
	res.Header().Set("Content-Type", "application/gzip")
	res.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	res.Header().Set("ETag", fmt.Sprintf(`"%x-%x"`, info.ModTime().UnixNano(), info.Size()))
	_ = http.NewResponseController(res).SetWriteDeadline(time.Now().Add(time.Hour))
	http.ServeContent(res, req, filename, info.ModTime(), file)
}
