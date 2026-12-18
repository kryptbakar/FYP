package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func fakeProc(t *testing.T) (string, *ProcmonCollector) {
	t.Helper()
	root := t.TempDir()
	proc := filepath.Join(root, "proc")
	mk := func(p, body string) {
		t.Helper()
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk(filepath.Join(proc, "10", "comm"), "sshd\n")
	mk(filepath.Join(proc, "10", "stat"), "10 (sshd) S 1 10 10 0 -1\n")
	mk(filepath.Join(proc, "11", "comm"), "bash\n")
	mk(filepath.Join(proc, "11", "cmdline"), "bash\x00-c\x00cat /etc/shadow\x00")
	mk(filepath.Join(proc, "11", "stat"), "11 (bash) S 10 11 11 0 -1\n")
	mk(filepath.Join(proc, "11", "status"), "Name:\tbash\nUid:\t1001\t1001\t1001\t1001\n")
	_ = os.Symlink("/usr/bin/bash", filepath.Join(proc, "11", "exe"))
	_ = os.Symlink("/home/alice", filepath.Join(proc, "11", "cwd"))
	_ = os.Symlink("/usr/sbin/sshd", filepath.Join(proc, "10", "exe"))
	mk(filepath.Join(proc, "10", "cmdline"), "sshd: alice@pts/0\x00")
	mk(filepath.Join(root, "passwd"), "root:x:0:0::/root:/bin/sh\nalice:x:1001:1001::/home/alice:/bin/bash\n")
	c := newProcmonCollector(time.Second, time.Second, nil)
	c.proc, c.users = proc, newUserNames(filepath.Join(root, "passwd"))
	return proc, c
}

func TestDescribeReadsTheProcessAndItsParent(t *testing.T) {
	_, c := fakeProc(t)
	s, ok := c.describe(11)
	if !ok {
		t.Fatal("pid 11 not described")
	}
	p := s.Payload
	want := map[string]any{"action": "exec", "pid": 11, "ppid": 10, "name": "bash",
		"cmdline": "bash -c cat /etc/shadow", "exe": "/usr/bin/bash", "parent_name": "sshd",
		"uid": 1001, "user": "alice", "cwd": "/home/alice", "parent_exe": "/usr/sbin/sshd",
		"parent_cmdline": "sshd: alice@pts/0"}
	for k, v := range want {
		if p[k] != v {
			t.Errorf("%s = %v, want %v", k, p[k], v)
		}
	}
	if _, ok := c.describe(99); ok {
		t.Error("a pid with no /proc entry must report gone")
	}
}

func TestPollModeReportsNewAndReusedPIDsAfterASilentBaseline(t *testing.T) {
	proc, c := fakeProc(t)
	c.mode = "poll"
	if got := c.poll(); len(got) != 0 {
		t.Fatalf("first poll must be a silent baseline, got %d", len(got))
	}
	_ = os.MkdirAll(filepath.Join(proc, "12"), 0o755)
	_ = os.WriteFile(filepath.Join(proc, "12", "comm"), []byte("nc\n"), 0o644)
	_ = os.WriteFile(filepath.Join(proc, "11", "comm"), []byte("python3\n"), 0o644) // pid reused
	got := c.poll()
	names := map[string]bool{}
	for _, s := range got {
		names[s.Payload["name"].(string)] = true
	}
	if len(got) != 2 || !names["nc"] || !names["python3"] {
		t.Fatalf("poll reported %v", names)
	}
}

func TestNetlinkQueueIsBoundedAndCountsLossAndExitedProcesses(t *testing.T) {
	_, c := fakeProc(t)
	c.maxQueue = 2
	at := time.Unix(1700000000, 0)
	for i := 0; i < 5; i++ {
		c.onExec(11, at)
	}
	c.onExec(99, at) // already exited
	got := c.drain()
	var procs, dropped, gone float64
	for _, s := range got {
		switch {
		case s.Kind == "process_event":
			procs++
			if !s.At.Equal(at) {
				t.Errorf("event time lost: %v", s.At)
			}
		case s.Payload["metric"] == "procmon_dropped":
			dropped = s.Payload["value"].(float64)
		case s.Payload["metric"] == "procmon_exited_before_read":
			gone = s.Payload["value"].(float64)
		}
	}
	if procs != 2 || dropped != 3 || gone != 1 {
		t.Fatalf("procs=%v dropped=%v gone=%v", procs, dropped, gone)
	}
	if len(c.drain()) != 0 {
		t.Fatal("drain must reset")
	}
}

// Review finding (2026-12-19): a kernel-side overflow (ENOBUFS) lost exec events silently.
func TestKernelOverflowIsReportedNotSilent(t *testing.T) {
	_, c := fakeProc(t)
	c.onOverflow()
	c.onOverflow()
	var got float64
	for _, s := range c.drain() {
		if s.Payload["metric"] == "procmon_kernel_overflow" {
			got = s.Payload["value"].(float64)
		}
	}
	if got != 2 {
		t.Fatalf("procmon_kernel_overflow = %v, want 2", got)
	}
	if len(c.drain()) != 0 {
		t.Fatal("drain must reset the overflow count")
	}
}

func TestProcConnectorRefusedOutsideTheInitialPIDNamespace(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "self", "ns"), 0o755)
	_ = os.Symlink("pid:[4026532201]", filepath.Join(root, "self", "ns", "pid"))
	if why := procConnectorUsable(root); why == "" {
		t.Fatal("a container PID namespace must not be trusted for the connector")
	}
	root2 := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root2, "self", "ns"), 0o755)
	_ = os.Symlink(initPIDNamespace, filepath.Join(root2, "self", "ns", "pid"))
	if why := procConnectorUsable(root2); why != "" {
		t.Fatalf("initial namespace refused: %s", why)
	}
}

// Live measurement (Linux, initial PID namespace, CAP_NET_ADMIN): start N short-lived
// processes and count how many each source reports. Run with VYREX_PROCMON_LIVE=1, e.g.
// docker run --pid=host --cap-add NET_ADMIN ... (agent/README.md "Process starts").
func TestLiveCaptureOfShortLivedProcesses(t *testing.T) {
	if os.Getenv("VYREX_PROCMON_LIVE") != "1" {
		t.Skip("VYREX_PROCMON_LIVE not set")
	}
	n := 200
	if v, err := strconv.Atoi(os.Getenv("VYREX_PROCMON_N")); err == nil && v > 0 {
		n = v
	}
	spawn := func() map[int]bool {
		pids := map[int]bool{}
		for i := 0; i < n; i++ {
			cmd := exec.Command("/bin/sh", "-c", "exit 0")
			if err := cmd.Run(); err != nil {
				t.Fatal(err)
			}
			pids[cmd.Process.Pid] = true
		}
		return pids
	}
	count := func(samples []Sample, pids map[int]bool) (seen int) {
		for _, s := range samples {
			if pid, ok := s.Payload["pid"].(int); ok && s.Kind == "process_event" && pids[pid] {
				seen++
			}
		}
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	nl := newProcmonCollector(time.Second, time.Second, nil)
	if _, err := nl.Collect(ctx); err != nil || nl.Mode() != "netlink" {
		t.Fatalf("netlink source unavailable here (mode %q)", nl.Mode())
	}
	time.Sleep(200 * time.Millisecond)
	pids := spawn()
	time.Sleep(1500 * time.Millisecond)
	nl.mu.Lock()
	gone := nl.gone
	nl.mu.Unlock()
	got := count(nl.drain(), pids)

	pl := newProcmonCollector(time.Second, time.Second, nil)
	pl.startOnce.Do(func() {}) // force the poll source
	pl.mode = "poll"
	pl.poll()
	pids2 := spawn()
	polled := count(pl.poll(), pids2)

	t.Logf("short-lived processes: netlink reported %d/%d with details (%d more exited before /proc was read); poll reported %d/%d",
		got, n, gone, polled, n)
	if got+gone < n*95/100 {
		t.Fatalf("netlink saw %d of %d exec events", got+gone, n)
	}
}
