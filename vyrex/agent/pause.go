package main

// session_pause and session_resume: freeze everything one login session is running, for a
// limited time, without ending any of it.
//
// Killing a process cannot be undone and destroys what was in its memory. Freezing it (SIGSTOP)
// stops an intruder at once, keeps the evidence, and is undone exactly by SIGCONT. The kernel's
// audit session number says which processes belong to a login, and it survives sudo and su, so
// changing user does not get anyone out of a frozen session.
//
// Refused, whatever the server signed: processes outside any login (system services), the
// session the agent itself runs in, accounts on the never-pause list, a session number that now
// belongs to someone else (the numbers restart at boot), and a session that carries a service.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

const (
	noSession       = 4294967295 // the kernel's "not part of a login"
	maxPauseProcs   = 512
	maxPausePasses  = 8
	clockTicksPerS  = 100 // USER_HZ, fixed at 100 on amd64 and arm64
	sessionServices = " dockerd containerd kubelet k3s k3s-server etcd postgres mysqld mariadbd nginx apache2 httpd named mongod redis-server java vyrex-agent systemd "
)

type frozenProc struct {
	PID   int    `json:"pid"`
	Start uint64 `json:"start"` // clock ticks since boot: with the pid, names one process for good
}

type procStat struct {
	frozenProc
	Name  string
	State byte
}

type freezer struct {
	proc  string // "/proc"; tests point it elsewhere
	kill  func(pid int, sig syscall.Signal) error
	self  int
	never []string // accounts whose sessions are never frozen
	users *userNames
}

func (r *Responder) newFreezer() *freezer {
	return &freezer{proc: "/proc", kill: syscall.Kill, self: os.Getpid(), never: r.cfg.NeverPause,
		users: newUserNames("/etc/passwd")}
}

func (f *freezer) stat(pid int) (procStat, bool) {
	b, err := os.ReadFile(filepath.Join(f.proc, strconv.Itoa(pid), "stat"))
	if err != nil {
		return procStat{}, false
	}
	s := string(b)
	open, end := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')') // the name may hold spaces and brackets
	if open < 0 || end < open {
		return procStat{}, false
	}
	rest := strings.Fields(s[end+1:])
	if len(rest) < 20 {
		return procStat{}, false
	}
	start, err := strconv.ParseUint(rest[19], 10, 64)
	return procStat{frozenProc{pid, start}, s[open+1 : end], rest[0][0]}, err == nil
}

func (f *freezer) number(pid int, file string) (uint64, bool) {
	b, err := os.ReadFile(filepath.Join(f.proc, strconv.Itoa(pid), file))
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n, err == nil
}

// members lists the live processes of a login session, oldest first (parents before children).
func (f *freezer) members(session uint64) []procStat {
	dirs, _ := filepath.Glob(filepath.Join(f.proc, "[0-9]*"))
	var out []procStat
	for _, d := range dirs {
		pid, err := strconv.Atoi(filepath.Base(d))
		if err != nil {
			continue
		}
		if n, ok := f.number(pid, "sessionid"); !ok || n != session {
			continue
		}
		if p, ok := f.stat(pid); ok && p.State != 'Z' && p.State != 'X' {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Start != out[j].Start {
			return out[i].Start < out[j].Start
		}
		return out[i].PID < out[j].PID
	})
	return out
}

func sessionParam(params map[string]any) (uint64, string) {
	n, ok := params["session"].(float64)
	if !ok || n < 1 || n >= noSession || n != float64(uint64(n)) {
		return 0, "invalid 'session' param: the number of one login session is needed (services have none)"
	}
	return uint64(n), ""
}

func stopped(p procStat) bool { return p.State == 'T' || p.State == 't' }

// Pause freezes the session and returns the processes it froze.
func (f *freezer) Pause(session uint64, user string) ([]frozenProc, string, error) {
	found := f.members(session)
	if len(found) == 0 {
		return nil, "", fmt.Errorf("login session %d has no processes: it has already ended", session)
	}
	if own, ok := f.number(f.self, "sessionid"); ok && own == session {
		return nil, "", errors.New("the agent itself runs in this session: refusing to freeze it")
	}
	if uid, ok := f.number(found[0].PID, "loginuid"); ok && uid != noSession {
		name := f.users.name(int(uid))
		if user != "" && name != user {
			return nil, "", fmt.Errorf("login session %d now belongs to %s, not %s: refusing", session, name, user)
		}
		for _, n := range f.never {
			if n == name {
				return nil, "", fmt.Errorf("sessions of %s are on this host's never-pause list", name)
			}
		}
	}
	for _, p := range found {
		if p.PID == 1 || p.PID == f.self || strings.Contains(sessionServices, " "+p.Name+" ") {
			return nil, "", fmt.Errorf("this session runs a service (%s, pid %d): freezing it would interrupt others, people must decide", p.Name, p.PID)
		}
	}
	if len(found) > maxPauseProcs {
		return nil, "", fmt.Errorf("this session has %d processes, more than %d: people must decide", len(found), maxPauseProcs)
	}
	var done []frozenProc
	seen := map[frozenProc]bool{}
	for pass := 0; pass < maxPausePasses; pass++ { // again while something was still able to fork
		fresh := 0
		for _, p := range f.members(session) {
			if stopped(p) || seen[p.frozenProc] { // already stopped by its owner: not ours to wake later
				continue
			}
			fresh++
			if err := f.kill(p.PID, syscall.SIGSTOP); err != nil {
				if errors.Is(err, syscall.ESRCH) {
					continue
				}
				f.Resume(done)
				return nil, "", fmt.Errorf("could not freeze pid %d (%s): %v; nothing is left frozen", p.PID, p.Name, err)
			}
			seen[p.frozenProc] = true
			done = append(done, p.frozenProc)
		}
		if fresh == 0 {
			break
		}
	}
	for _, p := range f.members(session) {
		if !stopped(p) && !f.settles(p.PID) {
			f.Resume(done)
			return nil, "", fmt.Errorf("pid %d (%s) is still running after it was told to stop; nothing is left frozen", p.PID, p.Name)
		}
	}
	return done, fmt.Sprintf("froze %d process(es) of login session %d", len(done), session), nil
}

// settles gives a process a moment to reach the stopped state (a busy one needs to return from
// the kernel first).
func (f *freezer) settles(pid int) bool {
	for i := 0; i < 20; i++ {
		p, ok := f.stat(pid)
		if !ok || stopped(p) || p.State == 'Z' {
			return true
		}
		sleepBriefly()
	}
	return false
}

// Resume wakes exactly the processes that were frozen, newest first so that a shell never sees
// its child stopped. A pid that now belongs to another process is left alone.
func (f *freezer) Resume(procs []frozenProc) (woken, gone int) {
	for i := len(procs) - 1; i >= 0; i-- {
		p, ok := f.stat(procs[i].PID)
		if !ok || p.Start != procs[i].Start || f.kill(p.PID, syscall.SIGCONT) != nil {
			gone++
			continue
		}
		woken++
	}
	return woken, gone
}

// Peer is the address the session was opened from, read from the kernel: the other end of the
// connection its own sshd holds. The environment (SSH_CONNECTION) is not used, because the
// person in the session can write anything there.
func (f *freezer) Peer(session uint64) string {
	inodes := map[string]bool{}
	for _, p := range f.members(session) {
		if p.Name != "sshd" && p.Name != "sshd-session" {
			continue
		}
		fds, _ := filepath.Glob(filepath.Join(f.proc, strconv.Itoa(p.PID), "fd", "*"))
		for _, fd := range fds {
			if l, err := os.Readlink(fd); err == nil && strings.HasPrefix(l, "socket:[") {
				inodes[strings.Trim(l, "socket:[]")] = true
			}
		}
	}
	if len(inodes) == 0 {
		return ""
	}
	for _, file := range []string{"net/tcp", "net/tcp6"} {
		b, _ := os.ReadFile(filepath.Join(f.proc, file))
		for _, line := range strings.Split(string(b), "\n") {
			c := strings.Fields(line)
			if len(c) < 10 || c[3] != "01" || !inodes[c[9]] {
				continue
			}
			if ip := hexAddr(c[2]); ip != "" && ip != "127.0.0.1" && ip != "::1" {
				return ip
			}
		}
	}
	return ""
}

// hexAddr decodes an address of /proc/net/tcp or tcp6 (32-bit words in host byte order).
func hexAddr(s string) string {
	h, _, ok := strings.Cut(s, ":")
	if !ok || (len(h) != 8 && len(h) != 32) {
		return ""
	}
	raw := make([]byte, 0, 16)
	for w := 0; w < len(h); w += 8 {
		n, err := strconv.ParseUint(h[w:w+8], 16, 32)
		if err != nil {
			return ""
		}
		raw = append(raw, byte(n), byte(n>>8), byte(n>>16), byte(n>>24))
	}
	return ipString(raw)
}
