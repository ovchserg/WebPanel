package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"time"
)

const statsRetention = 7 * 24 * time.Hour

type statsPeriod struct {
	window, step time.Duration
}

func parseStatsPeriod(value string) (statsPeriod, bool) {
	switch value {
	case "", "1h":
		return statsPeriod{time.Hour, time.Minute}, true
	case "24h":
		return statsPeriod{24 * time.Hour, 5 * time.Minute}, true
	case "7d":
		return statsPeriod{statsRetention, 30 * time.Minute}, true
	default:
		return statsPeriod{}, false
	}
}

func (w *worker) statsDB() storage {
	return storage{filepath.Join(filepath.Dir(w.db.path), "metrics.db")}
}

func saveServerSample(db storage, sample serverSample) error {
	data, err := json.Marshal(sample)
	if err != nil {
		return err
	}
	_, err = db.sql(fmt.Sprintf(`BEGIN;
CREATE TABLE IF NOT EXISTS samples (at INTEGER PRIMARY KEY, payload BLOB NOT NULL);
INSERT OR REPLACE INTO samples (at,payload) VALUES (%d,X'%s');
DELETE FROM samples WHERE at <= %d;
COMMIT;`, sample.At, hex.EncodeToString(data), sample.At-int64(statsRetention/time.Second)))
	return err
}

func loadServerSamples(db storage, start, end int64) ([]serverSample, error) {
	out, err := db.sql(fmt.Sprintf("SELECT CAST(payload AS TEXT) FROM samples WHERE at BETWEEN %d AND %d ORDER BY at;", start, end))
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(out))
	var samples []serverSample
	for decoder.More() {
		var sample serverSample
		if err := decoder.Decode(&sample); err != nil {
			return nil, err
		}
		samples = append(samples, sample)
	}
	return samples, nil
}

func (w *worker) collectServerStats() {
	var previous rawStats
	ticker := time.NewTicker(statsInterval)
	defer ticker.Stop()
	for {
		current := readServerStats()
		sample := makeServerSample(previous, current)
		w.latestStats.Store(&sample)
		if err := saveServerSample(w.statsDB(), sample); err != nil {
			log.Printf("Статистика сервера: %v", err)
		}
		previous = current
		<-ticker.C
	}
}

type statsPoint struct {
	At     int64              `json:"at"`
	Values map[string]float64 `json:"values,omitempty"`
}

type statsReport struct {
	Latest           *serverSample `json:"latest"`
	HistoryAvailable bool          `json:"historyAvailable"`
	Disk             string        `json:"disk"`
	Interface        string        `json:"interface"`
	Disks            []string      `json:"disks"`
	Interfaces       []string      `json:"interfaces"`
	Points           []statsPoint  `json:"points"`
}

func statsSeries(sample serverSample, disk, nic string) map[string]float64 {
	out := make(map[string]float64)
	if sample.CPU != nil {
		out["cpu"] = *sample.CPU
	}
	if sample.Memory != nil {
		out["memory"] = sample.Memory.percent()
	}
	d := sample.Disks[disk]
	if d.Usage != nil {
		out["diskUsed"] = d.Usage.Percent
	}
	if d.Rate != nil {
		out["diskRead"] = d.Rate.In
		out["diskWrite"] = d.Rate.Out
	}
	if network := sample.Network[nic]; network != nil {
		out["rx"] = network.In
		out["tx"] = network.Out
	}
	return out
}

func aggregateStats(samples []serverSample, start int64, period statsPeriod, disk, nic string) []statsPoint {
	count, step := int(period.window/period.step), int64(period.step/time.Second)
	type average struct {
		total float64
		count int
	}
	buckets := make([]map[string]average, count)
	for _, sample := range samples {
		if sample.At < start {
			continue
		}
		index := int((sample.At - start) / step)
		if index >= count {
			continue
		}
		if buckets[index] == nil {
			buckets[index] = make(map[string]average)
		}
		for key, value := range statsSeries(sample, disk, nic) {
			a := buckets[index][key]
			if key == "diskUsed" {
				a = average{total: value, count: 1}
			} else {
				a.total += value
				a.count++
			}
			buckets[index][key] = a
		}
	}
	points := make([]statsPoint, count)
	for i, bucket := range buckets {
		points[i].At = start + int64(i)*step
		if len(bucket) != 0 {
			points[i].Values = make(map[string]float64, len(bucket))
			for key, a := range bucket {
				points[i].Values[key] = a.total / float64(a.count)
			}
		}
	}
	return points
}

func (w *worker) serverStats(res http.ResponseWriter, req *http.Request) {
	query := req.URL.Query()
	period, ok := parseStatsPeriod(query.Get("period"))
	if !ok {
		http.Error(res, "Некорректный период статистики", http.StatusBadRequest)
		return
	}
	now := time.Now()
	start := now.Truncate(period.step).Add(period.step - period.window).Unix()
	report := statsReport{Latest: w.latestStats.Load(), Disk: "sites", Disks: []string{"sites"}, Interfaces: []string{}}
	samples, err := loadServerSamples(w.statsDB(), start, now.Unix())
	report.HistoryAvailable = err == nil
	if report.Latest == nil && len(samples) > 0 {
		report.Latest = &samples[len(samples)-1]
	}
	if current := report.Latest; current != nil {
		if _, ok := current.Disks["system"]; ok {
			report.Disks = append(report.Disks, "system")
		}
		for name := range current.Network {
			report.Interfaces = append(report.Interfaces, name)
		}
		slices.Sort(report.Interfaces)
		report.Interface = current.DefaultNetwork
		if report.Interface == "" && len(report.Interfaces) > 0 {
			report.Interface = report.Interfaces[0]
		}
	}
	if disk := query.Get("disk"); slices.Contains(report.Disks, disk) {
		report.Disk = disk
	}
	if nic := query.Get("interface"); slices.Contains(report.Interfaces, nic) {
		report.Interface = nic
	}
	report.Points = aggregateStats(samples, start, period, report.Disk, report.Interface)
	_ = json.NewEncoder(res).Encode(report)
}

func (p *panel) serveServerStats(w http.ResponseWriter, r *http.Request) {
	values := url.Values{}
	for _, key := range []string{"period", "disk", "interface"} {
		if value := r.URL.Query().Get(key); len(value) <= 64 && value != "" {
			values.Set(key, value)
		}
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://worker/server-stats?"+values.Encode(), nil)
	if err != nil {
		http.Error(w, "Статистика сервера недоступна", http.StatusBadGateway)
		return
	}
	res, err := p.rpc.Do(req)
	if err != nil {
		http.Error(w, "Статистика сервера недоступна", http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusBadRequest {
		http.Error(w, "Статистика сервера недоступна", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", res.Header.Get("Content-Type"))
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, res.Body)
}
