package main

import (
	"bufio"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProcmonCollector reports process starts as process_event samples (action "exec").
//
// Two sources, chosen at start-up (NFR-VAL-02 / item 49):
//
//   - netlink: the kernel's process-event connector (NETLINK_CONNECTOR, CN_IDX_PROC). The
//     kernel pushes an event at every exec, so short-lived commands (`cat /etc/shadow`,
//     `id`, a one-line reverse shell) are seen; the agent reads /proc/<pid> as soon as the
//     event arrives. Pure Go, no cgo, no BPF object. Needs CAP_NET_ADMIN and the initial PID
//     namespace (the kernel silently ignores listeners in any other PID namespace, so that is
//     checked explicitly rather than trusted). Under the systemd unit both hold.
//   - poll: diff the set of PIDs in /proc every PROCMON_POLL_SEC. Used when netlink is not
//     available (a container with its own PID namespace, no CAP_NET_ADMIN, not Linux). It
//     misses any process that starts and exits between two polls, which is most attack
//     one-liners; procmon_mode in the agent log says which source is running.
//
// Neither source sees syscalls inside a process or file reads; those stay with FIM, YARA and
// the network collector. Real eBPF remains the production upgrade (DECISIONS D-015).
type ProcmonCollector struct {
	every    time.Duration // drain interval (netlink) / poll interval (poll)
	pollUs   time.Duration
	proc     string // procfs root, "/proc" (tests point it elsewhere)
	log      *slog.Logger
	maxQueue int

	startOnce sync.Once
	mode      string // "netlink" or "poll"

	mu      sync.Mutex
	pending []Sample
	dropped int
	gone    int // exec events whose process had already exited before /proc was read
	// kernel-side losses: ENOBUFS reports from the netlink socket. Each one means at least
	// one exec event was lost before the agent saw it (an exec flood can be used to hide one).
	overflows int

	baseline map[int]string // poll mode: pid -> comm
	primed   bool

	users *userNames
}

func newProcmonCollector(drain, poll time.Duration, log *slog.Logger) *ProcmonCollector {
	if log == nil {
		log = slog.Default()
	}
	return &ProcmonCollector{every: drain, pollUs: poll, proc: "/proc", log: log,
		maxQueue: 4096, users: newUserNames("/etc/passwd")}
}

func (c *ProcmonCollector) Name() string { return "procmon" }

func (c *ProcmonCollector) Interval() time.Duration {
	if c.mode == "poll" && c.pollUs > 0 {
		return c.pollUs
	}
	return c.every
}

// Mode reports the source in use ("" before the first Collect).
func (c *ProcmonCollector) Mode() string { return c.mode }

func (c *ProcmonCollector) Collect(ctx context.Context) ([]Sample, error) {
	c.startOnce.Do(func() {
		why := procConnectorUsable(c.proc)
		if why == "" {
			if err := startProcConnector(ctx, c.onExec, c.onOverflow); err != nil {
				why = err.Error()
			}
		}
		if why == "" {
			c.mode = "netlink"
		} else {
			c.mode = "poll"
		}
		c.log.Info("procmon source", "procmon_mode", c.mode, "reason", why)
	})
	if c.mode == "netlink" {
		return c.drain(), nil
	}
	return c.poll(), nil
}

// onExec is called from the netlink reader for every exec event (tgid = process id).
func (c *ProcmonCollector) onExec(tgid int, at time.Time) {
	s, ok := c.describe(tgid)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !ok {
		c.gone++
		return
	}
	if len(c.pending) >= c.maxQueue {
		c.dropped++
		return
	}
	s.At = at
	c.pending = append(c.pending, s)
}

// onOverflow is called from the netlink reader when the kernel reports lost events.
func (c *ProcmonCollector) onOverflow() {
	c.mu.Lock()
	c.overflows++
	c.mu.Unlock()
}

func (c *ProcmonCollector) drain() []Sample {
	c.mu.Lock()
	out, dropped, gone, overflows := c.pending, c.dropped, c.gone, c.overflows
	c.pending, c.dropped, c.gone, c.overflows = nil, 0, 0, 0
	c.mu.Unlock()
	if overflows > 0 {
		c.log.Warn("process events lost in the kernel (netlink ENOBUFS)", "overflows", overflows)
		out = append(out, metric("procmon_kernel_overflow", float64(overflows), "overflows"))
	}
	if dropped > 0 {
		out = append(out, metric("procmon_dropped", float64(dropped), "events"))
	}
	if gone > 0 {
		out = append(out, metric("procmon_exited_before_read", float64(gone), "events"))
	}
	return out
}

func (c *ProcmonCollector) poll() []Sample {
	cur := c.pids()
	if !c.primed {
		c.baseline, c.primed = cur, true
		return nil // the first pass is a silent baseline
	}
	var out []Sample
	for pid, comm := range cur {
		if old, existed := c.baseline[pid]; existed && old == comm {
			continue
		}
		if s, ok := c.describe(pid); ok {
			out = append(out, s)
		}
	}
	c.baseline = cur
	return out
}

func (c *ProcmonCollector) pids() map[int]string {
	out := map[int]string{}
	entries, err := os.ReadDir(c.proc)
	if err != nil {
		return out // not Linux / no procfs
	}
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil {
			out[pid] = readTrimmed(filepath.Join(c.proc, e.Name(), "comm"))
		}
	}
	return out
}

// describe reads /proc/<pid> into a process_event. ok is false if the process is gone.
func (c *ProcmonCollector) describe(pid int) (Sample, bool) {
	base := filepath.Join(c.proc, strconv.Itoa(pid))
	comm := readTrimmed(filepath.Join(base, "comm"))
	if comm == "" {
		return Sample{}, false
	}
	pe := procInfo{pid: pid, ppid: readPPID(filepath.Join(base, "stat")), name: comm,
		cmdline: readCmdline(filepath.Join(base, "cmdline")), uid: readUID(filepath.Join(base, "status"))}
	pe.exe, _ = os.Readlink(filepath.Join(base, "exe"))
	pe.cwd, _ = os.Readlink(filepath.Join(base, "cwd"))
	pe.user = c.users.name(pe.uid)
	if pe.ppid > 0 {
		pb := filepath.Join(c.proc, strconv.Itoa(pe.ppid))
		pe.parent = readTrimmed(filepath.Join(pb, "comm"))
		pe.parentExe, _ = os.Readlink(filepath.Join(pb, "exe"))
		pe.parentCmd = readCmdline(filepath.Join(pb, "cmdline"))
	}
	return procEvent(pe), true
}

// procInfo is what procmon learns about one process start.
type procInfo struct {
	pid, ppid, uid                int // uid -1 = unknown
	name, cmdline, exe, cwd, user string
	parent, parentExe, parentCmd  string
}

// maxCmdline bounds one command line in telemetry (the OpenSearch keyword limit is 32 KiB).
const maxCmdline = 8192

// procEvent is the process_event payload. Field names follow the Sigma Linux process_creation
// taxonomy through the mapping in services/intel-enricher/sigma_pipeline.py: exe=Image,
// cmdline=CommandLine, parent_exe=ParentImage, parent_cmdline=ParentCommandLine,
// cwd=CurrentDirectory, user=User.
func procEvent(pi procInfo) Sample {
	p := map[string]any{"action": "exec", "pid": pi.pid, "ppid": pi.ppid, "name": pi.name,
		"cmdline": clip(pi.cmdline)}
	for k, v := range map[string]string{"exe": strings.TrimSuffix(pi.exe, " (deleted)"),
		"cwd": pi.cwd, "parent_name": pi.parent,
		"parent_exe":     strings.TrimSuffix(pi.parentExe, " (deleted)"),
		"parent_cmdline": clip(pi.parentCmd)} {
		if v != "" {
			p[k] = v
		}
	}
	if pi.uid >= 0 {
		p["uid"] = pi.uid
		p["user"] = pi.user
	}
	return Sample{Kind: "process_event", Payload: p}
}

func clip(s string) string {
	if len(s) > maxCmdline {
		return s[:maxCmdline]
	}
	return s
}

func readTrimmed(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// readCmdline turns the NUL-separated /proc/<pid>/cmdline into a readable string.
func readCmdline(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
}

// readPPID pulls the parent pid out of /proc/<pid>/stat. comm (field 2) can contain spaces
// and parentheses, so we split after the final ')'.
func readPPID(statPath string) int {
	b, err := os.ReadFile(statPath)
	if err != nil {
		return 0
	}
	s := string(b)
	i := strings.LastIndex(s, ")")
	if i < 0 || i+2 >= len(s) {
		return 0
	}
	fields := strings.Fields(s[i+2:])
	if len(fields) < 2 {
		return 0
	}
	ppid, _ := strconv.Atoi(fields[1])
	return ppid
}

// readUID returns the real uid from /proc/<pid>/status, or -1.
func readUID(statusPath string) int {
	f, err := os.Open(statusPath)
	if err != nil {
		return -1
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(sc.Text(), "Uid:"); ok {
			if fs := strings.Fields(rest); len(fs) > 0 {
				if n, err := strconv.Atoi(fs[0]); err == nil {
					return n
				}
			}
		}
	}
	return -1
}

// userNames maps uids to names from /etc/passwd, re-read at most once a minute.
type userNames struct {
	path   string
	mu     sync.Mutex
	byUID  map[int]string
	loaded time.Time
}

func newUserNames(path string) *userNames { return &userNames{path: path} }

func (u *userNames) name(uid int) string {
	if uid < 0 {
		return ""
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.byUID == nil || time.Since(u.loaded) > time.Minute {
		u.byUID, u.loaded = map[int]string{}, time.Now()
		if b, err := os.ReadFile(u.path); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				f := strings.Split(line, ":")
				if len(f) > 2 {
					if n, err := strconv.Atoi(f[2]); err == nil {
						u.byUID[n] = f[0]
					}
				}
			}
		}
	}
	if n, ok := u.byUID[uid]; ok {
		return n
	}
	return strconv.Itoa(uid)
}

// procConnectorUsable returns "" if the netlink process connector can work here, else why not.
// The kernel ignores PROC_CN_MCAST_LISTEN from outside the initial PID namespace without an
// error, so a container with its own PID namespace would subscribe and then see nothing.
func procConnectorUsable(proc string) string {
	link, err := os.Readlink(filepath.Join(proc, "self", "ns", "pid"))
	if err != nil {
		return "no " + proc + "/self/ns/pid"
	}
	if link != initPIDNamespace {
		return "not in the initial PID namespace (" + link + ")"
	}
	return ""
}

// PROC_PID_INIT_INO (include/linux/proc_ns.h): the initial PID namespace's inode.
const initPIDNamespace = "pid:[4026531836]"
