package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const statsInterval = time.Minute

type counterPair struct{ first, second uint64 }

type memoryStats struct {
	Total, Available uint64
}

type diskUsage struct {
	Total, Used, Available uint64
	Percent                float64
}

type statsRates struct {
	In, Out float64
}

type diskStats struct {
	ID    string
	Usage *diskUsage
	Rate  *statsRates
}

type serverSample struct {
	At             int64
	CPU            *float64
	Memory         *memoryStats
	Disks          map[string]diskStats
	Network        map[string]*statsRates
	DefaultNetwork string
}

type rawStats struct {
	at             time.Time
	cpu            *counterPair // Total and idle ticks.
	memory         *memoryStats
	disks          map[string]diskStats
	io             map[string]counterPair
	network        map[string]counterPair
	interfaces     map[string]int
	defaultNetwork string
}

func procText(path string) string {
	data, _ := os.ReadFile(path)
	return string(data)
}

func parseCPU(data string) *counterPair {
	line, _, _ := strings.Cut(data, "\n")
	fields := strings.Fields(line)
	if len(fields) < 9 || fields[0] != "cpu" {
		return nil
	}
	var cpu counterPair
	for i, field := range fields[1:9] {
		n, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return nil
		}
		cpu.first += n
		if i == 3 || i == 4 {
			cpu.second += n
		}
	}
	return &cpu
}

func parseMemory(data string) *memoryStats {
	values := make(map[string]uint64)
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if n, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
			values[fields[0]] = n
		}
	}
	total := values["MemTotal:"]
	available, found := values["MemAvailable:"]
	if total == 0 || !found || available > total {
		return nil
	}
	return &memoryStats{Total: total * 1024, Available: available * 1024}
}

func (m memoryStats) percent() float64 {
	return 100 * float64(m.Total-m.Available) / float64(m.Total)
}

func parseCounters(first, second string) (counterPair, bool) {
	a, errA := strconv.ParseUint(first, 10, 64)
	b, errB := strconv.ParseUint(second, 10, 64)
	return counterPair{a, b}, errA == nil && errB == nil
}

func parseDiskCounters(data string) map[string]counterPair {
	out := make(map[string]counterPair)
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 10 {
			if pair, ok := parseCounters(fields[5], fields[9]); ok {
				out[fields[0]+":"+fields[1]] = pair
			}
		}
	}
	return out
}

func parseNetworkCounters(data string) map[string]counterPair {
	out := make(map[string]counterPair)
	for _, line := range strings.Split(data, "\n") {
		name, counters, found := strings.Cut(line, ":")
		fields := strings.Fields(counters)
		if found && len(fields) >= 16 {
			if pair, ok := parseCounters(fields[0], fields[8]); ok {
				out[strings.TrimSpace(name)] = pair
			}
		}
	}
	return out
}

func primaryNetwork(ipv4, ipv6 string, interfaces map[string]int) string {
	// IPv4 is preferred on a dual-stack host.
	best := ""
	bestMetric := ^uint64(0)
	for _, line := range strings.Split(ipv4, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" || interfaces[f[0]] == 0 {
			continue
		}
		flags, _ := strconv.ParseUint(f[3], 16, 64)
		metric, err := strconv.ParseUint(f[6], 10, 64)
		if flags&1 != 0 && err == nil && (best == "" || metric < bestMetric) {
			best, bestMetric = f[0], metric
		}
	}
	if best != "" {
		return best
	}
	for _, line := range strings.Split(ipv6, "\n") {
		f := strings.Fields(line)
		if len(f) != 10 || f[1] != "00" || f[3] != "00" || interfaces[f[9]] == 0 {
			continue
		}
		flags, _ := strconv.ParseUint(f[8], 16, 64)
		metric, err := strconv.ParseUint(f[5], 16, 64)
		if flags&1 != 0 && flags&0x200 == 0 && err == nil && (best == "" || metric < bestMetric) {
			best, bestMetric = f[9], metric
		}
	}
	return best
}

var mountEscapes = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

func mountDevice(data, path string) string {
	matched, id := "", ""
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		mount := mountEscapes.Replace(fields[4])
		if (mount == "/" || path == mount || strings.HasPrefix(path, mount+"/")) && len(mount) >= len(matched) {
			matched, id = mount, fields[2]
		}
	}
	return id
}

func parseDiskUsage(data string) *diskUsage {
	_, contents, _ := strings.Cut(data, "\n")
	fields := strings.Fields(contents)
	if len(fields) != 4 {
		return nil
	}
	size, errSize := strconv.ParseUint(fields[0], 10, 64)
	used, errUsed := strconv.ParseUint(fields[1], 10, 64)
	available, errAvailable := strconv.ParseUint(fields[2], 10, 64)
	percent, errPercent := strconv.ParseUint(strings.TrimSuffix(fields[3], "%"), 10, 64)
	if errSize != nil || errUsed != nil || errAvailable != nil || errPercent != nil || size == 0 {
		return nil
	}
	return &diskUsage{Total: size, Used: used, Available: available, Percent: float64(percent)}
}

func readDiskUsage(path string) *diskUsage {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	data, err := run(ctx, "df", []string{"--output=size,used,avail,pcent", "--block-size=1", "--", path}, nil, nil)
	if err != nil {
		return nil
	}
	return parseDiskUsage(string(data))
}

func readServerStats() rawStats {
	s := rawStats{
		at: time.Now(), cpu: parseCPU(procText("/proc/stat")), memory: parseMemory(procText("/proc/meminfo")),
		disks: make(map[string]diskStats), io: parseDiskCounters(procText("/proc/diskstats")),
		network: parseNetworkCounters(procText("/proc/net/dev")), interfaces: make(map[string]int),
	}
	if interfaces, err := net.Interfaces(); err == nil {
		for _, nic := range interfaces {
			if nic.Flags&net.FlagLoopback == 0 {
				s.interfaces[nic.Name] = nic.Index
			}
		}
	}
	s.defaultNetwork = primaryNetwork(procText("/proc/net/route"), procText("/proc/net/ipv6_route"), s.interfaces)
	mounts := procText("/proc/self/mountinfo")
	sitesPath := webRoot
	if resolved, err := filepath.EvalSymlinks(sitesPath); err == nil {
		sitesPath = resolved
	}
	sitesDevice, rootDevice := mountDevice(mounts, sitesPath), mountDevice(mounts, "/")
	s.disks["sites"] = diskStats{ID: sitesDevice, Usage: readDiskUsage(sitesPath)}
	if rootDevice != "" && rootDevice != sitesDevice {
		s.disks["system"] = diskStats{ID: rootDevice, Usage: readDiskUsage("/")}
	}
	return s
}

func counterRates(before, after counterPair, scale, seconds float64) *statsRates {
	if after.first < before.first || after.second < before.second {
		return nil
	}
	return &statsRates{
		In:  float64(after.first-before.first) * scale / seconds,
		Out: float64(after.second-before.second) * scale / seconds,
	}
}

func makeServerSample(previous, current rawStats) serverSample {
	s := serverSample{At: current.at.Unix(), Memory: current.memory, Disks: current.disks,
		Network: make(map[string]*statsRates), DefaultNetwork: current.defaultNetwork}
	elapsed := current.at.Sub(previous.at)
	continuous := !previous.at.IsZero() && elapsed > 0 && elapsed <= statsInterval+statsInterval/2
	if before, after := previous.cpu, current.cpu; continuous && before != nil && after != nil {
		if total, idle := counterRates(*before, *after, 1, elapsed.Seconds()), after.second; total != nil && total.In > 0 && total.Out <= total.In && idle <= after.first {
			value := 100 * (1 - total.Out/total.In)
			s.CPU = &value
		}
	}
	for name, disk := range current.disks {
		before, wasPresent := previous.io[disk.ID]
		after, present := current.io[disk.ID]
		if continuous && wasPresent && present && previous.disks[name].ID == disk.ID {
			// Block I/O counters report sectors in 512-byte units.
			disk.Rate = counterRates(before, after, 512, elapsed.Seconds())
			s.Disks[name] = disk
		}
	}
	for name, index := range current.interfaces {
		s.Network[name] = nil
		before, wasPresent := previous.network[name]
		after, present := current.network[name]
		if continuous && wasPresent && present && previous.interfaces[name] == index {
			s.Network[name] = counterRates(before, after, 8.0/1e6, elapsed.Seconds())
		}
	}
	return s
}

func (s *serverSample) summary() []metric {
	cpu, memory, disk := "Недоступно", "Недоступно", "Недоступно"
	if s != nil && time.Now().Unix()-s.At <= int64(2*statsInterval/time.Second) {
		if s.CPU != nil {
			cpu = fmt.Sprintf("%.0f%%", *s.CPU)
		}
		if m := s.Memory; m != nil {
			memory = fmt.Sprintf("%.1f / %.1f ГиБ", float64(m.Total-m.Available)/1073741824, float64(m.Total)/1073741824)
		}
		if usage := s.Disks["sites"].Usage; usage != nil {
			disk = fmt.Sprintf("%.0f%%", usage.Percent)
		}
	}
	return []metric{{"Процессор", cpu}, {"Память", memory}, {"Диск с сайтами", disk}}
}
