package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// fakeHost builds a /proc + dpkg tree:
//
//	pid 100 nginx: maps libssl.so.3 (deleted: upgraded after it started) and libc; listens on :443
//	pid 200 cron:  maps libc only; no sockets
//	pid 300 other: in another mount namespace (a container): must be skipped
func fakeHost(t *testing.T) *RuntimeCollector {
	t.Helper()
	root := t.TempDir()
	proc := filepath.Join(root, "proc")
	mk := func(p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, p string) {
		t.Helper()
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}
	// boot at 2026-11-30 00:00:00 UTC; nginx started 1000 s later (ticks = 100000)
	boot := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	mk(filepath.Join(proc, "stat"), "cpu 1 2 3\nbtime "+itoa(boot.Unix())+"\n")
	link("/", filepath.Join(proc, "self", "root"))

	mk(filepath.Join(proc, "100", "comm"), "nginx\n")
	link("/usr/sbin/nginx", filepath.Join(proc, "100", "exe"))
	link("/", filepath.Join(proc, "100", "root"))
	mk(filepath.Join(proc, "100", "stat"), "100 (nginx: master) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100000 0 0\n")
	mk(filepath.Join(proc, "100", "maps"),
		"55d0-55d1 r-xp 00000000 08:01 11 /usr/sbin/nginx\n"+
			"7f00-7f01 r-xp 00000000 08:01 22 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)\n"+
			"7f01-7f02 r--p 00001000 08:01 22 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)\n"+
			"7f02-7f03 r-xp 00000000 08:01 33 /usr/lib/x86_64-linux-gnu/libc.so.6\n"+
			"7f03-7f04 rw-p 00000000 00:00 0 \n"+
			"7ffc-7ffd r-xp 00000000 00:00 0 [vdso]\n")
	link("socket:[9001]", filepath.Join(proc, "100", "fd", "3"))
	link("/dev/null", filepath.Join(proc, "100", "fd", "0"))

	mk(filepath.Join(proc, "200", "comm"), "cron\n")
	link("/usr/sbin/cron", filepath.Join(proc, "200", "exe"))
	link("/", filepath.Join(proc, "200", "root"))
	mk(filepath.Join(proc, "200", "maps"), "7f02-7f03 r-xp 00000000 08:01 33 /usr/lib/x86_64-linux-gnu/libc.so.6\n")

	mk(filepath.Join(proc, "300", "comm"), "containerd-app\n")
	link("/var/lib/docker/overlay/xyz/merged", filepath.Join(proc, "300", "root"))
	mk(filepath.Join(proc, "300", "maps"), "7f00-7f01 r-xp 00000000 08:01 44 /usr/lib/libfoo.so.1 (deleted)\n")

	// a LISTEN socket on :443 (0x01BB) with inode 9001, and a non-listening one
	mk(filepath.Join(proc, "net", "tcp"),
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9001 1\n"+
			"   1: 0100007F:1F90 0100007F:D431 01 00000000:00000000 00:00000000 00000000     0        0 9002 1\n")

	info := filepath.Join(root, "dpkg")
	// merged /usr: libssl3 lists the /lib spelling; the process maps the /usr/lib one
	mk(filepath.Join(info, "libssl3:amd64.list"), "/.\n/lib/x86_64-linux-gnu/libssl.so.3\n")
	mk(filepath.Join(info, "libc6:amd64.list"), "/usr/lib/x86_64-linux-gnu/libc.so.6\n")
	mk(filepath.Join(info, "nginx-core.list"), "/usr/sbin/nginx\n")

	log := filepath.Join(root, "dpkg.log")
	// times are local in dpkg.log; tests run with TZ unset or UTC in CI, so use UTC explicitly
	mk(log, "2026-11-29 09:00:00 upgrade libssl3:amd64 3.0.9-1 3.0.11-1\n"+ // before nginx started
		"2026-11-30 06:00:00 upgrade libssl3:amd64 3.0.11-1 3.0.15-1\n"+ // after: nginx runs 3.0.11-1
		"2026-11-30 07:00:00 status installed libssl3:amd64 3.0.15-1\n")
	c := newRuntimeCollector(time.Hour)
	c.proc, c.dpkgInfo, c.dpkgLogs = proc, info, []string{log}
	return c
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func byPackage(samples []Sample) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, s := range samples {
		out[s.Payload["package"].(string)] = s.Payload
	}
	return out
}

func TestRuntimeReportsGhostWithTheVersionStillRunning(t *testing.T) {
	defer func(l *time.Location) { time.Local = l }(time.Local)
	time.Local = time.UTC
	c := fakeHost(t)
	samples, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	pk := byPackage(samples)
	ssl, ok := pk["libssl3"]
	if !ok {
		t.Fatalf("libssl3 not attributed (merged /usr spelling): %v", pk)
	}
	if ssl["deleted"] != true || ssl["listening"] != true {
		t.Fatalf("libssl3 should be a ghost in a listening process: %v", ssl)
	}
	gs := ssl["ghosts"].([]ghost)
	if len(gs) != 1 || gs[0].Comm != "nginx" || gs[0].PID != 100 {
		t.Fatalf("one ghost (nginx, pid 100), data segment not double-counted: %+v", gs)
	}
	if gs[0].OldVersion != "3.0.11-1" || gs[0].NewVersion != "3.0.15-1" {
		t.Fatalf("running version is the old side of the FIRST upgrade after start: %+v", gs[0])
	}
	if len(gs[0].Ports) != 1 || gs[0].Ports[0] != 443 {
		t.Fatalf("the ghost process's own ports: %v", gs[0].Ports)
	}
	if ports := ssl["ports"].([]int); len(ports) != 1 || ports[0] != 443 {
		t.Fatalf("ports = %v, want [443]", ports)
	}
}

func TestRuntimeTiersAndSkips(t *testing.T) {
	defer func(l *time.Location) { time.Local = l }(time.Local)
	time.Local = time.UTC
	samples, _ := fakeHost(t).Collect(context.Background())
	pk := byPackage(samples)
	libc := pk["libc6"]
	if libc == nil || libc["deleted"] != false || libc["processes"] != 2 || libc["listening"] != true {
		t.Fatalf("libc6 loaded by nginx (listening) and cron, not a ghost: %v", libc)
	}
	if _, ok := pk["nginx-core"]; !ok {
		t.Fatal("the executable itself is attributed to its package")
	}
	for name, p := range pk {
		for _, l := range p["libs"].([]string) {
			if l == "/usr/lib/libfoo.so.1" {
				t.Fatalf("process in another mount namespace must be skipped (got it under %q)", name)
			}
		}
	}
	snap := samples[0].Payload["snapshot"]
	for _, s := range samples {
		if s.Kind != "runtime_package" || s.Payload["snapshot"] != snap || s.Payload["snapshot_rows"] != len(samples) {
			t.Fatalf("one snapshot that states its size: %v", s.Payload)
		}
	}
}

func TestMapsLineParsing(t *testing.T) {
	cases := []struct {
		line    string
		ok      bool
		path    string
		deleted bool
	}{
		{"7f00-7f01 r-xp 00000000 08:01 22 /usr/lib/libssl.so.3 (deleted)", true, "/usr/lib/libssl.so.3", true},
		{"7f00-7f01 r--p 00000000 08:01 22 /usr/lib/libssl.so.3", false, "", false},                   // not executable
		{"7f00-7f01 r-xp 00000000 00:00 0 [vdso]", false, "", false},                                  // not a file
		{"7f00-7f01 r-xp 00000000 00:05 9 /memfd:jit (deleted)", false, "", false},                    // memfd
		{"7f00-7f01 r-xp 00000000 08:01 7 /opt/my app/lib x.so", true, "/opt/my app/lib x.so", false}, // spaces
	}
	for _, tc := range cases {
		m, ok := parseMapsLine(tc.line)
		if ok != tc.ok || m.path != tc.path || m.deleted != tc.deleted {
			t.Errorf("%q -> %+v %v", tc.line, m, ok)
		}
	}
}

func TestRunningVersionWithoutStartTimeUsesLatestUpgrade(t *testing.T) {
	ups := []upgrade{{at: time.Unix(200, 0), old: "2", new: "3"}, {at: time.Unix(100, 0), old: "1", new: "2"}}
	if u, _ := runningVersion(ups, time.Time{}); u.old != "2" {
		t.Fatalf("got %+v", u)
	}
	if u, _ := runningVersion(ups, time.Unix(150, 0)); u.old != "2" {
		t.Fatalf("started between upgrades: runs 2, got %+v", u)
	}
	if u, _ := runningVersion(ups, time.Unix(50, 0)); u.old != "1" {
		t.Fatalf("started before both: runs 1, got %+v", u)
	}
	if _, ok := runningVersion(nil, time.Time{}); ok {
		t.Fatal("no upgrade on record: version unknown")
	}
}
