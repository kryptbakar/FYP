package main

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// RuntimeCollector reports which installed packages are actually IN USE, and which running
// processes still execute code their package has since replaced on disk (innovations A1 and
// A2 of the 6-month plan).
//
// When a library such as libssl is upgraded, a process that loaded it before keeps running
// the OLD code until it restarts. The kernel shows the replaced file in /proc/<pid>/maps
// with a " (deleted)" suffix. Package scanners (Trivy, Grype, and VYREX's own matcher) read
// the package database, so they call the CVE fixed while the running service is still
// exposed: a "ghost" vulnerability.
//
// Every cycle (hourly by default, with the package inventory) it:
//  1. reads every process's file-backed executable mappings and its socket inodes;
//  2. reads the listening sockets (/proc/net/{tcp,tcp6,udp,udp6}) to tie ports to processes;
//  3. attributes each mapped path to its dpkg package (streaming /var/lib/dpkg/info/*.list
//     and keeping only the paths actually mapped, so memory stays small);
//  4. for a replaced file, finds the version the process is still running: the "old" side
//     of the first dpkg upgrade after the process started (/var/log/dpkg.log).
//
// It ships one runtime_package sample per package in use, as one snapshot (like the
// inventory). Enrichment turns them into ghost findings and runtime-exposure tiers.
//
// Limits: reading other processes' maps needs root (the agent runs privileged). Processes in
// another mount namespace (containers) are skipped: their paths name THEIR filesystem, not
// the host's dpkg database, so attributing them here would be wrong.
type RuntimeCollector struct {
	every    time.Duration
	proc     string // "/proc"
	dpkgInfo string // "/var/lib/dpkg/info"
	dpkgLogs []string
	now      func() time.Time
	maxPer   int // processes listed per package
}

func newRuntimeCollector(every time.Duration) *RuntimeCollector {
	return &RuntimeCollector{every: every, proc: "/proc", dpkgInfo: "/var/lib/dpkg/info",
		dpkgLogs: []string{"/var/log/dpkg.log.1", "/var/log/dpkg.log"}, now: time.Now, maxPer: 10}
}

func (c *RuntimeCollector) Name() string            { return "runtime" }
func (c *RuntimeCollector) Interval() time.Duration { return c.every }

type mapping struct {
	path    string
	deleted bool
}

type runProc struct {
	pid     int
	comm    string
	exe     string
	started time.Time
	maps    []mapping
	sockets map[uint64]bool
}

type upgrade struct {
	at       time.Time
	old, new string
}

type ghost struct {
	PID        int    `json:"pid"`
	Comm       string `json:"comm"`
	Exe        string `json:"exe"`
	Lib        string `json:"lib"`
	StartedAt  string `json:"started_at,omitempty"`
	OldVersion string `json:"old_version,omitempty"`
	NewVersion string `json:"new_version,omitempty"`
	UpgradedAt string `json:"upgraded_at,omitempty"`
	Ports      []int  `json:"ports,omitempty"` // this process's listening ports
}

func (c *RuntimeCollector) Collect(ctx context.Context) ([]Sample, error) {
	procs := c.processes()
	if len(procs) == 0 {
		return nil, nil
	}
	listen := c.listening()
	mapped := map[string]bool{}
	for _, p := range procs {
		for _, m := range p.maps {
			mapped[m.path] = true
		}
	}
	owner := c.owners(mapped)
	ups := c.upgrades()
	return c.build(procs, listen, owner, ups), nil
}

// build aggregates per package. Pure: everything it needs is passed in (tested directly).
func (c *RuntimeCollector) build(procs []runProc, listen map[uint64]int, owner map[string]string,
	ups map[string][]upgrade) []Sample {
	type agg struct {
		pids   map[int]bool
		comms  map[string]bool
		ports  map[int]bool
		ghosts []ghost
		libs   map[string]bool
	}
	pkgs := map[string]*agg{}
	get := func(name string) *agg {
		a := pkgs[name]
		if a == nil {
			a = &agg{pids: map[int]bool{}, comms: map[string]bool{}, ports: map[int]bool{}, libs: map[string]bool{}}
			pkgs[name] = a
		}
		return a
	}
	for _, p := range procs {
		var ports []int
		for ino := range p.sockets {
			if port, ok := listen[ino]; ok {
				ports = append(ports, port)
			}
		}
		seen := map[string]bool{}
		for _, m := range p.maps {
			name := owner[m.path]
			if name == "" && !m.deleted {
				continue // not from a package and not a ghost: nothing to say
			}
			key := name
			if key == "" {
				key = "?" + m.path // a replaced file dpkg no longer lists (its soname changed)
			}
			a := get(key)
			a.libs[m.path] = true
			if !seen[key] {
				seen[key] = true
				a.pids[p.pid] = true
				a.comms[p.comm] = true
				for _, port := range ports {
					a.ports[port] = true
				}
			}
			// one entry per process per package (libc6 alone maps libc and the loader)
			if m.deleted && len(a.ghosts) < c.maxPer && !hasGhost(a.ghosts, p.pid) {
				sort.Ints(ports)
				g := ghost{PID: p.pid, Comm: p.comm, Exe: p.exe, Lib: m.path, Ports: ports}
				if !p.started.IsZero() {
					g.StartedAt = p.started.UTC().Format(time.RFC3339)
				}
				if u, ok := runningVersion(ups[name], p.started); ok {
					g.OldVersion, g.NewVersion, g.UpgradedAt = u.old, u.new, u.at.UTC().Format(time.RFC3339)
				}
				a.ghosts = append(a.ghosts, g)
			}
		}
	}
	names := make([]string, 0, len(pkgs))
	for n := range pkgs {
		names = append(names, n)
	}
	sort.Strings(names)
	snap := strconv.FormatInt(c.now().UnixNano(), 36)
	out := make([]Sample, 0, len(names))
	for _, n := range names {
		a := pkgs[n]
		pkg := n
		if strings.HasPrefix(n, "?") {
			pkg = ""
		}
		out = append(out, Sample{Kind: "runtime_package", Payload: map[string]any{
			"snapshot": snap, "snapshot_rows": len(names),
			"package":   pkg,
			"processes": len(a.pids),
			"comms":     capList(keys(a.comms), c.maxPer),
			"ports":     intKeys(a.ports),
			"listening": len(a.ports) > 0,
			"libs":      capList(keys(a.libs), c.maxPer),
			"deleted":   len(a.ghosts) > 0,
			"ghosts":    a.ghosts,
		}})
	}
	return out
}

// runningVersion: the version a process started at `started` is still running. It is the OLD
// side of the first upgrade after the process started (a later upgrade replaced a file the
// process never loaded). With no start time, or no upgrade after it, the latest upgrade.
func runningVersion(ups []upgrade, started time.Time) (upgrade, bool) {
	if len(ups) == 0 {
		return upgrade{}, false
	}
	sorted := append([]upgrade(nil), ups...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].at.Before(sorted[j].at) })
	if !started.IsZero() {
		for _, u := range sorted {
			if u.at.After(started) {
				return u, true
			}
		}
	}
	return sorted[len(sorted)-1], true
}

func hasGhost(gs []ghost, pid int) bool {
	for _, g := range gs {
		if g.PID == pid {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------ /proc --------

func (c *RuntimeCollector) processes() []runProc {
	ents, err := os.ReadDir(c.proc)
	if err != nil {
		return nil
	}
	btime := c.bootTime()
	selfRoot, _ := os.Readlink(filepath.Join(c.proc, "self", "root"))
	var out []runProc
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join(c.proc, e.Name())
		if root, err := os.Readlink(filepath.Join(dir, "root")); err == nil && selfRoot != "" && root != selfRoot {
			continue // another mount namespace: its paths are not ours to attribute
		}
		maps := parseMaps(filepath.Join(dir, "maps"))
		if len(maps) == 0 {
			continue // kernel thread, or not readable
		}
		p := runProc{pid: pid, maps: maps, sockets: socketInodes(filepath.Join(dir, "fd"))}
		if b, err := os.ReadFile(filepath.Join(dir, "comm")); err == nil {
			p.comm = strings.TrimSpace(string(b))
		}
		p.exe, _ = os.Readlink(filepath.Join(dir, "exe"))
		p.exe = strings.TrimSuffix(p.exe, " (deleted)")
		p.started = startTime(filepath.Join(dir, "stat"), btime)
		out = append(out, p)
	}
	return out
}

// parseMaps returns each distinct file-backed EXECUTABLE mapping. Data-only mappings of a
// library are skipped (the code segment is what matters), and so are anonymous regions,
// [heap]/[stack]/[vdso], and /dev, /proc, /sys, memfd files.
func parseMaps(path string) []mapping {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	seen := map[string]bool{}
	var out []mapping
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		m, ok := parseMapsLine(sc.Text())
		if ok && !seen[m.path] {
			seen[m.path] = true
			out = append(out, m)
		}
	}
	return out
}

func parseMapsLine(line string) (mapping, bool) {
	// address perms offset dev inode pathname
	fields := strings.Fields(line)
	if len(fields) < 6 || !strings.Contains(fields[1], "x") {
		return mapping{}, false
	}
	idx := strings.Index(line, fields[5])
	p := strings.TrimSpace(line[idx:])
	if !strings.HasPrefix(p, "/") {
		return mapping{}, false
	}
	deleted := strings.HasSuffix(p, " (deleted)")
	p = strings.TrimSuffix(p, " (deleted)")
	for _, skip := range []string{"/dev/", "/proc/", "/sys/", "/memfd:"} {
		if strings.HasPrefix(p, skip) {
			return mapping{}, false
		}
	}
	return mapping{path: p, deleted: deleted}, true
}

func socketInodes(fdDir string) map[uint64]bool {
	out := map[uint64]bool{}
	ents, err := os.ReadDir(fdDir)
	if err != nil {
		return out
	}
	for _, e := range ents {
		l, err := os.Readlink(filepath.Join(fdDir, e.Name()))
		if err != nil || !strings.HasPrefix(l, "socket:[") {
			continue
		}
		if ino, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]"), 10, 64); err == nil {
			out[ino] = true
		}
	}
	return out
}

// listening maps socket inode -> local port for listening TCP sockets and bound UDP sockets.
func (c *RuntimeCollector) listening() map[uint64]int {
	out := map[uint64]int{}
	for _, f := range []struct {
		name, state string
	}{{"tcp", "0A"}, {"tcp6", "0A"}, {"udp", "07"}, {"udp6", "07"}} {
		parseNetTable(filepath.Join(c.proc, "net", f.name), f.state, out)
	}
	return out
}

func parseNetTable(path, state string, out map[uint64]int) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for i, line := range strings.Split(string(b), "\n") {
		fs := strings.Fields(line)
		if i == 0 || len(fs) < 10 || fs[3] != state {
			continue
		}
		local := fs[1]
		colon := strings.LastIndex(local, ":")
		if colon < 0 {
			continue
		}
		port, err1 := strconv.ParseInt(local[colon+1:], 16, 32)
		ino, err2 := strconv.ParseUint(fs[9], 10, 64)
		if err1 == nil && err2 == nil && ino != 0 {
			out[ino] = int(port)
		}
	}
}

func (c *RuntimeCollector) bootTime() time.Time {
	b, err := os.ReadFile(filepath.Join(c.proc, "stat"))
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "btime ") {
			if s, err := strconv.ParseInt(strings.TrimSpace(line[6:]), 10, 64); err == nil {
				return time.Unix(s, 0)
			}
		}
	}
	return time.Time{}
}

// startTime: field 22 of /proc/<pid>/stat is the start time in clock ticks after boot. The
// comm field may contain spaces and parentheses, so fields are counted after the LAST ')'.
func startTime(statPath string, btime time.Time) time.Time {
	b, err := os.ReadFile(statPath)
	if err != nil || btime.IsZero() {
		return time.Time{}
	}
	s := string(b)
	r := strings.LastIndex(s, ")")
	if r < 0 {
		return time.Time{}
	}
	fs := strings.Fields(s[r+1:])
	if len(fs) < 20 {
		return time.Time{}
	}
	ticks, err := strconv.ParseInt(fs[19], 10, 64)
	if err != nil {
		return time.Time{}
	}
	const hz = 100 // USER_HZ is 100 on every mainstream Linux build
	return btime.Add(time.Duration(ticks) * time.Second / hz)
}

// ------------------------------------------------------------------ dpkg ---------

// owners attributes mapped paths to dpkg packages. Only the paths in `want` are kept; with
// merged /usr a library may be listed as /lib/... and mapped as /usr/lib/... (or the reverse),
// so both spellings are tried.
func (c *RuntimeCollector) owners(want map[string]bool) map[string]string {
	alt := map[string]string{}
	for p := range want {
		alt[p] = p
		if strings.HasPrefix(p, "/usr/") {
			alt[strings.TrimPrefix(p, "/usr")] = p
		} else {
			alt["/usr"+p] = p
		}
	}
	out := map[string]string{}
	lists, _ := filepath.Glob(filepath.Join(c.dpkgInfo, "*.list"))
	for _, l := range lists {
		name := strings.TrimSuffix(filepath.Base(l), ".list")
		if i := strings.Index(name, ":"); i >= 0 {
			name = name[:i] // libssl3:amd64 -> libssl3
		}
		f, err := os.Open(l)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if orig, ok := alt[sc.Text()]; ok {
				out[orig] = name
			}
		}
		f.Close()
	}
	return out
}

// upgrades reads dpkg's log: "2026-11-30 10:00:01 upgrade libssl3:amd64 3.0.11-1 3.0.15-1".
func (c *RuntimeCollector) upgrades() map[string][]upgrade {
	out := map[string][]upgrade{}
	for _, path := range c.dpkgLogs {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			name, u, ok := parseDpkgLogLine(sc.Text())
			if ok {
				out[name] = append(out[name], u)
			}
		}
		f.Close()
	}
	return out
}

func parseDpkgLogLine(line string) (string, upgrade, bool) {
	fs := strings.Fields(line)
	if len(fs) != 6 || fs[2] != "upgrade" || fs[4] == "<none>" {
		return "", upgrade{}, false
	}
	at, err := time.ParseInLocation("2006-01-02 15:04:05", fs[0]+" "+fs[1], time.Local)
	if err != nil {
		return "", upgrade{}, false
	}
	name := fs[3]
	if i := strings.Index(name, ":"); i >= 0 {
		name = name[:i]
	}
	return name, upgrade{at: at, old: fs[4], new: fs[5]}, true
}

// ------------------------------------------------------------------ helpers ------

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func intKeys(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

func capList(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
