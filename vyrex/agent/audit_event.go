package main

import (
	"log/slog"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// auditAssembler turns audit records into telemetry samples: process_event for program starts
// and audit_event for everything else. It groups the records of one kernel event by serial
// number, remembers recent processes so a child can name its parent even after the parent has
// exited, and folds repeats.
type auditAssembler struct {
	decoys  *decoySet // files nobody has a reason to open (decoy.go)
	mu      sync.Mutex
	groups  map[uint64]*auditGroup
	out     []Sample
	dropped int
	max     int

	procs     map[int]procInfo // pid -> last program started there
	procAge   []int            // insertion order, for eviction
	lookup    func(pid int) (procInfo, bool)
	users     *userNames
	selfPID   int
	recent    map[string]time.Time // repeat suppression
	fanout    map[string]*connFan
	syscalls  map[int]string
	urgent    func(Sample)     // told at once of a decoy touch or tampering (reflex.go)
	peer      func(int) string // the address a session was opened from, when its login was not seen
	logins    map[int]string   // session -> the address it was opened from
	tampered  chan struct{}    // a change that blinds the sensor was seen: startAudit repairs it
	unwatched chan struct{}    // a watched directory was deleted, and its rule with it
	log       *slog.Logger
}

type auditGroup struct {
	recs []auditRecord
	at   time.Time
}

// connFan counts the distinct peers and ports one program of one login session tried.
type connFan struct {
	since    time.Time
	ports    map[string]struct{}
	hosts    map[string]struct{}
	reported bool
}

const (
	auditProcCache = 16384
	auditRepeat    = 30 * time.Second // the same program touching the same file: one event
	auditFanWindow = 60 * time.Second
	auditFanPorts  = 20 // distinct (host, port) pairs in the window = scan-like
)

func newAuditAssembler(users *userNames, lookup func(int) (procInfo, bool), syscalls map[int]string, selfPID int, log *slog.Logger) *auditAssembler {
	return &auditAssembler{groups: map[uint64]*auditGroup{}, max: 16384, procs: map[int]procInfo{},
		logins: map[int]string{}, lookup: lookup, users: users, selfPID: selfPID, recent: map[string]time.Time{},
		fanout: map[string]*connFan{}, syscalls: syscalls, tampered: make(chan struct{}, 1), unwatched: make(chan struct{}, 1), log: log}
}

// add takes one record. Grouped events are finished by their EOE record.
func (a *auditAssembler) add(typ uint16, text string) {
	r, ok := parseAuditRecord(typ, text)
	if !ok {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if u, known := auditUserTypes[typ]; known {
		if typ == 1325 && a.groups[r.serial] != nil {
			return // part of a syscall group already described by its SYSCALL record
		}
		a.emitUser(u[0], u[1], r)
		return
	}
	switch typ {
	case audEOE:
		if g := a.groups[r.serial]; g != nil {
			delete(a.groups, r.serial)
			a.finish(g.recs)
		}
	case audSyscall, audPath, audSockaddr, audCwd, audExecve, audProctl:
		g := a.groups[r.serial]
		if g == nil {
			g = &auditGroup{at: r.at}
			a.groups[r.serial] = g
		}
		g.recs = append(g.recs, r)
	}
}

// drain returns the samples so far, finishing groups whose EOE was lost.
func (a *auditAssembler) drain(now time.Time) ([]Sample, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for s, g := range a.groups {
		if now.Sub(g.at) > 5*time.Second {
			delete(a.groups, s)
			a.finish(g.recs)
		}
	}
	for k, t := range a.recent {
		if now.Sub(t) > auditRepeat {
			delete(a.recent, k)
		}
	}
	for k, f := range a.fanout {
		if now.Sub(f.since) > auditFanWindow {
			delete(a.fanout, k)
		}
	}
	out, dropped := a.out, a.dropped
	a.out, a.dropped = nil, 0
	return out, dropped
}

func (a *auditAssembler) emit(s Sample) {
	if act := s.Payload["action"]; a.urgent != nil && (act == "decoy_touched" || act == "sensor_tamper") {
		go a.urgent(s) // not under this lock, and not held up by a full queue
	}
	if len(a.out) >= a.max {
		a.dropped++
		return
	}
	a.out = append(a.out, s)
}

func (a *auditAssembler) repeat(at time.Time, parts ...string) bool {
	k := strings.Join(parts, "\x00")
	if t, ok := a.recent[k]; ok && at.Sub(t) < auditRepeat {
		return true
	}
	a.recent[k] = at
	return false
}

func (a *auditAssembler) remember(p procInfo) {
	if _, ok := a.procs[p.pid]; !ok {
		a.procAge = append(a.procAge, p.pid)
		if len(a.procAge) > auditProcCache {
			delete(a.procs, a.procAge[0])
			a.procAge = a.procAge[1:]
		}
	}
	a.procs[p.pid] = p
}

func (a *auditAssembler) proc(pid int) (procInfo, bool) {
	if pid <= 0 {
		return procInfo{}, false
	}
	if p, ok := a.procs[pid]; ok {
		return p, true
	}
	if a.lookup != nil {
		if p, ok := a.lookup(pid); ok {
			a.remember(p) // before the ancestors, so a pid that is its own ancestor ends the walk
			p.lineage = a.childLineage(p.ppid)
			a.remember(p)
			return p, true
		}
	}
	return procInfo{}, false
}

// childLineage is the lineage of a process whose parent is ppid: at most the ten nearest
// ancestors, by program name.
func (a *auditAssembler) childLineage(ppid int) string {
	pp, ok := a.proc(ppid)
	if !ok {
		return ""
	}
	name := lineageName(pp)
	parts := append(strings.Split(pp.lineage, "/"), name)
	if pp.lineage == "" {
		parts = []string{name}
	}
	if len(parts) > 10 {
		parts = parts[len(parts)-10:]
	}
	return strings.Join(parts, "/")
}

// Where packaged software lives. Only root can write there, and a write there is reported.
var packagedDirs = []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/usr/libexec/", "/lib/", "/var/lib/dpkg/info/", "/etc/update-motd.d/"}

func packaged(path string) bool {
	path = filepath.Clean(path)
	for _, d := range packagedDirs {
		if strings.HasPrefix(path, d) {
			return true
		}
	}
	return false
}

// lineageName names a process for the lineage: its program, or the packaged script an
// interpreter is running ("unattended-upgrade", not "python3.11"). Rules trust some of these
// names (dpkg, run-parts), so a program outside the packaged directories is only ever
// "unpackaged": copying a tool to /tmp/dpkg gains nothing.
func lineageName(p procInfo) string {
	if p.exe == "" {
		return p.name
	}
	if !packaged(p.exe) {
		return "unpackaged"
	}
	base := filepath.Base(p.exe)
	for _, in := range []string{"python", "perl", "dash", "bash", "sh", "ruby"} {
		if !strings.HasPrefix(base, in) {
			continue
		}
		argv := p.argv
		if argv == nil {
			argv = strings.Fields(p.cmdline)
		}
		for _, a := range argv[min(1, len(argv)):] {
			if strings.HasPrefix(a, "-") {
				if strings.ContainsAny(a, "ceEmM") { // code on the command line, not a script
					break
				}
				continue
			}
			if packaged(a) {
				return filepath.Base(a)
			}
			break
		}
		break
	}
	return base
}

func (a *auditAssembler) finish(recs []auditRecord) {
	var sc *auditRecord
	for i := range recs {
		if recs[i].typ == audSyscall {
			sc = &recs[i]
			break
		}
	}
	if sc == nil {
		return
	}
	pid, ppid := sc.num("pid"), sc.num("ppid")
	if pid == a.selfPID || ppid == a.selfPID {
		return // the agent's own work, and the helpers it starts
	}
	argv := auditArgv(recs)
	if len(argv) > 0 {
		a.exec(sc, recs, pid, ppid, argv)
		return
	}
	key := strings.TrimPrefix(sc.str("key"), auditKeyPrefix)
	p, known := a.proc(pid)
	base := map[string]any{"pid": pid, "ppid": ppid, "exe": strings.TrimSuffix(sc.str("exe"), " (deleted)"),
		"name": sc.str("comm"), "success": sc.fields["success"] == "yes", "syscall": a.syscalls[sc.num("syscall")]}
	a.identity(base, *sc)
	if known {
		base["cmdline"] = clip(p.cmdline)
		if p.parentExe != "" {
			base["parent_exe"] = p.parentExe
		}
		if p.lineage != "" {
			base["lineage"] = p.lineage
		}
	}
	exe, _ := base["exe"].(string)
	send := func(action string, extra map[string]any) {
		pl := make(map[string]any, len(base)+len(extra)+1)
		for k, v := range base {
			pl[k] = v
		}
		for k, v := range extra {
			pl[k] = v
		}
		pl["action"] = action
		a.emit(Sample{Kind: "audit_event", Payload: pl, At: sc.at})
	}
	switch key {
	case "read", "write":
		// The kernel's "read" class also covers listing attributes and links: ls is not a reader.
		if sys, _ := base["syscall"].(string); key == "read" && !strings.HasPrefix(sys, "open") {
			return
		}
		for _, it := range auditPaths(recs) {
			action := "file_read"
			if key == "write" {
				action = "file_write"
				switch it.nametype {
				case "DELETE":
					action = "file_delete"
				case "CREATE":
					action = "file_create"
				default:
					if sys, _ := base["syscall"].(string); strings.Contains(sys, "chmod") ||
						strings.Contains(sys, "chown") || strings.Contains(sys, "xattr") || strings.Contains(sys, "utime") {
						action = "file_attr"
					}
				}
			}
			if key == "write" && accountToolTemp(it.path) {
				continue
			}
			if a.repeat(sc.at, action, exe, it.path, strconv.Itoa(sc.num("ses"))) {
				continue
			}
			if d, ok := a.decoys.get(it.path); ok {
				ex := map[string]any{"path": it.path, "decoy_kind": d.Kind, "operation": action}
				if ses, in := base["session"].(int); in && base["login_ip"] == nil && a.peer != nil {
					if ip := a.peer(ses); ip != "" {
						a.logins[ses], ex["login_ip"] = ip, ip
					}
				}
				send("decoy_touched", ex)
				continue
			}
			ex := map[string]any{"path": it.path}
			if c := map[string]string{"file_create": "created", "file_write": "modified",
				"file_delete": "deleted", "file_attr": "attr"}[action]; c != "" {
				ex["change"] = c // the same word fim_event uses
			}
			send(action, ex)
		}
	case "connect", "bind":
		for _, r := range recs {
			if r.typ != audSockaddr {
				continue
			}
			ip, port, ok := parseSockaddr(r.fields["saddr"])
			if !ok || port == 0 {
				continue
			}
			if key == "bind" {
				if !a.repeat(sc.at, "bind", exe, ip, strconv.Itoa(port)) {
					send("bind", map[string]any{"local_ip": ip, "local_port": port})
				}
				continue
			}
			a.connect(sc, exe, ip, port, send)
		}
	default:
		if key == "bpf_load" {
			delete(sc.fields, "a1") // an address, different every time
		}
		if key == "" || a.repeat(sc.at, key, exe, strconv.Itoa(pid), sc.fields["a0"], sc.fields["a1"]) {
			return
		}
		ex := map[string]any{}
		for _, k := range []string{"a0", "a1", "a2"} {
			ex[k] = sc.fields[k]
		}
		if fam, ok := map[string]string{"2": "inet", "a": "inet6", "11": "packet"}[sc.fields["a0"]]; ok && key == "raw_socket" {
			ex["family"] = fam
		}
		if ps := auditPaths(recs); len(ps) > 0 {
			ex["path"] = ps[0].path
		}
		send(key, ex)
	}
}

// connect reports an outbound connection once per program and peer, and a scan-like spread of
// peers once per program and session.
func (a *auditAssembler) connect(sc *auditRecord, exe, ip string, port int, send func(string, map[string]any)) {
	fk := exe + "\x00" + strconv.Itoa(sc.num("ses"))
	f := a.fanout[fk]
	if f == nil || sc.at.Sub(f.since) > auditFanWindow {
		f = &connFan{since: sc.at, ports: map[string]struct{}{}, hosts: map[string]struct{}{}}
		a.fanout[fk] = f
	}
	if len(f.ports) < 4096 {
		f.ports[ip+":"+strconv.Itoa(port)] = struct{}{}
		f.hosts[ip] = struct{}{}
	}
	if len(f.ports) >= auditFanPorts && !f.reported && port != 53 {
		f.reported = true
		send("connect_fanout", map[string]any{"distinct_peers": len(f.ports), "distinct_hosts": len(f.hosts), "remote_ip": ip})
	}
	if len(f.ports) > auditFanPorts || a.repeat(sc.at, "connect", exe, ip, strconv.Itoa(port)) {
		return
	}
	send("connect", map[string]any{"remote_ip": ip, "remote_port": port, "direction": "outbound"})
}

func (a *auditAssembler) exec(sc *auditRecord, recs []auditRecord, pid, ppid int, argv []string) {
	if sc.fields["success"] == "no" {
		return
	}
	pi := procInfo{pid: pid, ppid: ppid, uid: sc.num("uid"), name: sc.str("comm"),
		exe: strings.TrimSuffix(sc.str("exe"), " (deleted)"), cmdline: strings.Join(argv, " "), argv: argv}
	for _, r := range recs {
		if r.typ == audCwd {
			pi.cwd = r.str("cwd")
		}
	}
	pi.user = a.users.name(pi.uid)
	if pp, ok := a.proc(ppid); ok {
		pi.parent, pi.parentExe, pi.parentCmd = pp.name, pp.exe, pp.cmdline
	}
	pi.lineage = a.childLineage(ppid)
	a.remember(pi)
	s := procEvent(pi)
	s.At = sc.at
	a.identity(s.Payload, *sc)
	a.emit(s)
}

// identity adds who is behind the event. auid is the account that logged in, which survives
// sudo and su; ses is the kernel's login session number.
func (a *auditAssembler) identity(p map[string]any, r auditRecord) {
	if uid := r.num("uid"); uid >= 0 && uid != 4294967295 {
		p["uid"], p["user"] = uid, a.users.name(uid)
	}
	if e := r.num("euid"); e >= 0 && e != 4294967295 {
		p["euid"] = e
	}
	if auid := r.num("auid"); auid >= 0 && auid != 4294967295 {
		p["login_user"] = a.users.name(auid)
	}
	if ses := r.num("ses"); ses >= 0 && ses != 4294967295 {
		p["session"] = ses
		if ip := a.logins[ses]; ip != "" {
			p["login_ip"] = ip
		}
	}
	if t := r.str("tty"); t != "" && t != "(none)" {
		p["tty"] = t
	}
}

func (a *auditAssembler) emitUser(name, action string, r auditRecord) {
	if r.num("pid") == a.selfPID {
		return
	}
	p := map[string]any{"action": action, "type": name, "success": true}
	if res := strings.Trim(r.fields["res"], `"'`); res != "" {
		p["success"] = res == "success" || res == "1" || res == "yes"
	}
	a.identity(p, r)
	if pid := r.num("pid"); pid >= 0 {
		p["pid"] = pid
	}
	for k, f := range map[string]string{"exe": "exe", "name": "comm", "account": "acct", "remote_ip": "addr",
		"operation": "op", "unit": "unit", "terminal": "terminal", "cwd": "cwd", "device": "dev",
		"signal": "sig", "table": "table"} {
		if v := r.str(f); v != "" {
			p[k] = v
		}
	}
	if c := r.str("cmd"); c != "" {
		p["cmdline"] = clip(c)
	}
	if ip, _ := p["remote_ip"].(string); ip == "127.0.0.1" || ip == "" {
		delete(p, "remote_ip")
	} else if ses, in := p["session"].(int); in && p["success"] == true && (name == "USER_LOGIN" || name == "USER_START") && net.ParseIP(ip) != nil {
		// Written by the login program as root, so it can be trusted, unlike SSH_CONNECTION.
		if len(a.logins) >= 4096 {
			a.logins = map[int]string{}
		}
		a.logins[ses], p["login_ip"] = ip, ip
	}
	if action == "service" {
		p["unit"] = r.str("unit")
	}
	if _, gone := r.fields["dir"]; gone && action == "audit_config" {
		// The deletion itself is reported as a file event; here only the rule has to come back.
		select {
		case a.unwatched <- struct{}{}:
		default:
		}
		return
	}
	if action == "audit_config" {
		what, ours := auditConfigChange(r)
		if ours {
			return
		}
		if what != "" {
			a.tamperLocked(what, p, r.at)
			return
		}
	}
	if a.repeat(r.at, name, r.fields["acct"], r.fields["op"], r.fields["unit"], r.fields["table"], r.fields["res"], r.fields["pid"]) {
		return
	}
	a.emit(Sample{Kind: "audit_event", Payload: p, At: r.at})
}

// auditConfigChange judges a CONFIG_CHANGE record: what it does to the sensor ("" if nothing),
// and whether it is the agent's own doing. The agent only ever adds rules with its own key
// prefix and sets values that let it see more.
func auditConfigChange(r auditRecord) (what string, ours bool) {
	op, key := r.str("op"), r.str("key")
	switch {
	case op == "remove_rule" && strings.HasPrefix(key, auditKeyPrefix):
		return "rules_removed", false
	case op == "remove_rule":
		ses := r.num("ses")
		return "", key == "" && (ses < 0 || ses == 4294967295) // repair moves the agent's keyless rules
	case op == "add_rule" || op == "add rule":
		return "", strings.HasPrefix(key, auditKeyPrefix)
	case r.fields["audit_enabled"] == "0":
		return "audit_disabled", false
	case r.num("audit_rate_limit") > 0:
		return "rate_limited", false
	case op == "set" && strings.HasPrefix(r.str("audit_enabled"), "2"):
		return "audit_locked", false
	case op == "set":
		return "", true
	}
	return "", false
}

// tamper reports that something is blinding the kernel sensor and asks startAudit to repair it.
func (a *auditAssembler) tamper(what string, at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tamperLocked(what, map[string]any{"type": "STATUS"}, at)
}

func (a *auditAssembler) tamperLocked(what string, p map[string]any, at time.Time) {
	select {
	case a.tampered <- struct{}{}:
	default:
	}
	p["action"], p["operation"], p["success"] = "sensor_tamper", what, true
	if !a.repeat(at, "sensor_tamper", what) {
		a.emit(Sample{Kind: "audit_event", Payload: p, At: at})
	}
}

// agentKilled reports that the previous agent ended without being stopped.
func (a *auditAssembler) agentKilled(pid int, at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.emit(Sample{Kind: "audit_event", At: at, Payload: map[string]any{
		"action": "sensor_tamper", "operation": "agent_killed", "type": "STATUS", "pid": pid, "success": true}})
}

// accountToolTemp: the lock, backup and temporary files useradd, passwd and vipw make beside
// the account databases. The databases themselves are still reported.
func accountToolTemp(p string) bool {
	base, ok := strings.CutPrefix(p, "/etc/")
	if !ok {
		return false
	}
	if base == ".pwd.lock" {
		return true
	}
	for _, db := range []string{"passwd", "shadow", "group", "gshadow", "subuid", "subgid"} {
		if rest, ok := strings.CutPrefix(base, db); ok && rest != "" {
			return rest == "+" || rest == "-" || strings.Trim(rest, ".0123456789") == "" || rest == ".lock"
		}
	}
	return false
}
