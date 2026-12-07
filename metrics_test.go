package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServerStatsCounters(t *testing.T) {
	now := time.Now()
	before := rawStats{
		at: now, cpu: parseCPU("cpu 10 0 0 90 0 0 0 0 99 0\n"),
		disks:      map[string]diskStats{"sites": {ID: "8:1"}},
		io:         parseDiskCounters("8 1 sda1 12 0 100 0 0 0 200 0\n"),
		network:    parseNetworkCounters(" eth0: 1000 0 0 0 0 0 0 0 2000 0 0 0 0 0 0 0"),
		interfaces: map[string]int{"eth0": 2},
	}
	after := rawStats{
		at: now.Add(time.Minute), cpu: parseCPU("cpu 35 0 0 165 0 0 0 0 199 0\n"),
		memory:     parseMemory("MemTotal: 1024 kB\nMemAvailable: 0 kB\n"),
		disks:      map[string]diskStats{"sites": {ID: "8:1", Usage: parseDiskUsage("1B-blocks Used Available Use%\n1024 768 256 75%\n")}},
		io:         parseDiskCounters("8 1 sda1 12 0 160 0 0 0 320 0\n"),
		network:    parseNetworkCounters(" eth0: 7501000 0 0 0 0 0 0 0 2000 0 0 0 0 0 0 0"),
		interfaces: map[string]int{"eth0": 2},
	}
	sample := makeServerSample(before, after)
	values := statsSeries(sample, "sites", "eth0")
	for key, expected := range map[string]float64{"cpu": 25, "memory": 100, "diskUsed": 75, "diskRead": 512, "diskWrite": 1024, "rx": 1, "tx": 0} {
		if got, ok := values[key]; !ok || got != expected {
			t.Errorf("%s = %v, present %v, want %v", key, got, ok, expected)
		}
	}
	after.disks["sites"] = diskStats{ID: "8:2", Usage: after.disks["sites"].Usage}
	after.io["8:2"] = counterPair{900, 999}
	after.interfaces["eth0"] = 3
	after.cpu = parseCPU("cpu 1 0 0 2 0 0 0 0\n")
	sample = makeServerSample(before, after)
	if sample.CPU != nil || sample.Network["eth0"] != nil || sample.Disks["sites"].Rate != nil || sample.Disks["sites"].Usage == nil {
		t.Fatalf("counter reset or device replacement was presented as activity: %+v", sample)
	}
	if parseMemory("MemTotal: 1024 kB") != nil || parseDiskUsage("unavailable") != nil || parseCPU("cpu invalid") != nil {
		t.Fatal("invalid source should produce missing data")
	}
	if counterRates(counterPair{100, 100}, counterPair{99, 130}, 1, 60) != nil {
		t.Fatal("decreasing counter should produce a missing rate")
	}
	after.at = now.Add(3 * time.Minute)
	if late := makeServerSample(before, after); late.CPU != nil || late.Network["eth0"] != nil {
		t.Fatal("a long sampling gap should not produce rates")
	}
}

func TestServerStatsMountAndRoute(t *testing.T) {
	mounts := "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n24 22 8:3 / /srv/webpanel/sites rw - ext4 /dev/sda3 rw\n25 22 8:4 / /srv/site\\040files rw - ext4 /dev/sda4 rw"
	for path, want := range map[string]string{"/": "8:1", "/srv/webpanel/other": "8:1", "/srv/webpanel/sites": "8:3", "/srv/webpanel/sites/file": "8:3", "/srv/webpanel/sites-backup": "8:1", "/srv/site files": "8:4"} {
		if got := mountDevice(mounts, path); got != want {
			t.Fatalf("mount for %q = %s, want %s", path, got, want)
		}
	}
	interfaces := map[string]int{"ens3": 2, "ens4": 3}
	routes := "ens3 00000000 01000000 0003 0 0 100 00000000 0 0 0\nens4 00000000 01000000 0003 0 0 50 00000000 0 0 0"
	if got := primaryNetwork(routes, "", interfaces); got != "ens4" {
		t.Fatalf("wrong IPv4 default interface: %s", got)
	}
	route6 := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000000 00000000 00000003 ens3"
	if got := primaryNetwork("", route6, interfaces); got != "ens3" {
		t.Fatalf("wrong IPv6 default interface: %s", got)
	}
}

func TestServerStatsPersistenceAndBuckets(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 unavailable")
	}
	db := storage{filepath.Join(t.TempDir(), "metrics.db")}
	now := time.Now().Truncate(5 * time.Minute)
	start := now.Unix() - 600
	sample := func(at int64, cpu, capacity float64) serverSample {
		return serverSample{At: at, CPU: &cpu, Disks: map[string]diskStats{"sites": {Usage: &diskUsage{Percent: capacity}}}}
	}
	for _, s := range []serverSample{
		sample(now.Add(-statsRetention-time.Minute).Unix(), 5, 40),
		sample(start, 0, 40), sample(start+60, 100, 41), sample(now.Unix(), 10, 42),
	} {
		if err := saveServerSample(db, s); err != nil {
			t.Fatal(err)
		}
	}
	samples, err := loadServerSamples(storage{db.path}, 0, now.Unix())
	if err != nil || len(samples) != 3 {
		t.Fatalf("expected 3 persisted samples after pruning, got %d: %v", len(samples), err)
	}
	points := aggregateStats(samples, start, statsPeriod{15 * time.Minute, 5 * time.Minute}, "sites", "")
	if len(points) != 3 || points[0].Values["cpu"] != 50 || points[0].Values["diskUsed"] != 41 ||
		points[1].Values != nil || points[2].Values["cpu"] != 10 {
		t.Fatalf("wrong average, most recent capacity or gap: %+v", points)
	}
}

func TestServerStatsPageAndAuth(t *testing.T) {
	const host = "panel.example.test"
	secret := sha256.Sum256([]byte("test-secret"))
	calls := 0
	p := newPanel(host, hex.EncodeToString(secret[:]), &http.Client{Transport: rpcTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Path != "/server-stats" || req.URL.Query().Get("period") != "7d" {
			t.Fatalf("unexpected worker request: %s", req.URL)
		}
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rec).Encode(statsReport{HistoryAvailable: true})
		return rec.Result(), nil
	})})
	session := fmt.Sprintf("test-%d", time.Now().Add(time.Hour).Unix())
	get := func(path string, loggedIn bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://"+host+path, nil)
		if loggedIn {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session + "." + p.mac(session)})
		}
		out := httptest.NewRecorder()
		p.request(out, req)
		return out
	}
	if get("/server-stats", false).Code != 303 || get("/server-stats/data", false).Code != 401 || calls != 0 {
		t.Fatal("statistics should require authentication")
	}
	page := get("/server-stats", true)
	if page.Code != 200 || !strings.Contains(page.Body.String(), "Статистика сервера") ||
		strings.Contains(page.Body.String(), `id="new-site"`) || !strings.Contains(page.Header().Get("Content-Security-Policy"), "connect-src 'self'") {
		t.Fatal("statistics page or its CSP was not rendered correctly")
	}
	if result := get("/server-stats/data?period=7d", true); result.Code != 200 || calls != 1 {
		t.Fatalf("authorized request was not forwarded: %d / %d", result.Code, calls)
	}
}
