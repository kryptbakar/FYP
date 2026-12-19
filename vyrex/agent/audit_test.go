package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testAssembler() *auditAssembler {
	u := newUserNames("/nonexistent")
	return newAuditAssembler(u, nil, map[int]string{221: "execve", 56: "openat", 35: "unlinkat", 53: "fchmodat", 203: "connect"}, 999, nil)
}

func feed(a *auditAssembler, serial int, recs ...string) {
	for _, r := range recs {
		var typ uint16
		var body string
		i := strings.IndexByte(r, '|')
		fmt.Sscanf(r[:i], "%d", &typ)
		body = fmt.Sprintf("audit(1766170000.%03d:%d): %s", serial%1000, serial, r[i+1:])
		a.add(typ, body)
	}
	a.add(audEOE, fmt.Sprintf("audit(1766170000.%03d:%d): ", serial%1000, serial))
}

func auditContractSample(t *testing.T) Sample {
	t.Helper()
	a := testAssembler()
	feed(a, 1, `1300|arch=c00000b7 syscall=56 success=yes exit=3 ppid=10 pid=11 auid=1000 uid=0 euid=0 tty=pts0 ses=4 comm="cat" exe="/usr/bin/cat" key="vyrex-read"`,
		`1307|cwd="/etc"`, `1302|item=0 name="shadow" nametype=NORMAL`)
	out, _ := a.drain(time.Now())
	if len(out) != 1 {
		t.Fatalf("audit contract sample: %d", len(out))
	}
	return out[0]
}

func TestAuditExecKeepsArgumentsParentAndLogin(t *testing.T) {
	a := testAssembler()
	// argument with a space is hex-encoded; a long one arrives in pieces
	feed(a, 1, `1300|arch=c00000b7 syscall=221 success=yes exit=0 ppid=5 pid=10 auid=1000 uid=0 gid=0 euid=0 tty=pts1 ses=7 comm="bash" exe="/usr/bin/bash" key="vyrex-exec"`,
		`1309|argc=3 a0="bash" a1="-c" a2=6964203E202F746D702F78`, `1307|cwd="/root"`)
	feed(a, 2, `1300|arch=c00000b7 syscall=221 success=yes exit=0 ppid=10 pid=11 auid=1000 uid=0 gid=0 euid=0 tty=(none) ses=7 comm="id" exe="/usr/bin/id" key="vyrex-exec"`,
		`1309|argc=2 a0="id" a1_len=12 a1[0]="-u"`, `1309|a1[1]="n"`, `1307|cwd=2F726F6F742F612062`)
	out, _ := a.drain(time.Now())
	if len(out) != 2 {
		t.Fatalf("want 2 samples, got %d", len(out))
	}
	p, q := out[0].Payload, out[1].Payload
	if p["cmdline"] != "bash -c id > /tmp/x" || p["session"] != 7 || p["login_user"] != "1000" || p["tty"] != "pts1" {
		t.Fatalf("exec payload: %v", p)
	}
	if q["cmdline"] != "id -un" || q["parent_cmdline"] != "bash -c id > /tmp/x" || q["parent_exe"] != "/usr/bin/bash" || q["cwd"] != "/root/a b" {
		t.Fatalf("child payload: %v", q)
	}
	if q["lineage"] != "bash" || fmt.Sprint(q["argv"]) != "[id -un]" || len(p["argv"].([]string)) != 3 {
		t.Fatalf("lineage and arguments: %v", q)
	}
	if out[0].At.UnixMilli() != 1766170000001 {
		t.Fatalf("event time is the kernel's: %v", out[0].At)
	}
}

func TestAuditFileEventsAndRepeats(t *testing.T) {
	a := testAssembler()
	sc := func(sys int, key string) string {
		return fmt.Sprintf(`1300|arch=c00000b7 syscall=%d success=yes exit=0 ppid=5 pid=10 auid=4294967295 uid=0 euid=0 ses=4294967295 comm="x" exe="/usr/bin/x" key="vyrex-%s"`, sys, key)
	}
	feed(a, 1, sc(56, "write"), `1307|cwd="/etc"`, `1302|item=0 name="/etc/" nametype=PARENT`, `1302|item=1 name="cron.d/a" nametype=CREATE`)
	feed(a, 2, sc(56, "write"), `1307|cwd="/etc"`, `1302|item=1 name="cron.d/a" nametype=CREATE`) // repeat
	feed(a, 3, sc(35, "write"), `1307|cwd="/etc"`, `1302|item=1 name="../var/log/a" nametype=DELETE`)
	feed(a, 4, sc(53, "write"), `1307|cwd="/"`, `1302|item=0 name="/etc/passwd" nametype=NORMAL`)
	out, _ := a.drain(time.Now())
	var got []string
	for _, s := range out {
		got = append(got, fmt.Sprint(s.Payload["action"], " ", s.Payload["path"]))
		if _, ok := s.Payload["session"]; ok {
			t.Fatal("an unset session must not be reported")
		}
	}
	if strings.Join(got, ",") != "file_create /etc/cron.d/a,file_delete /var/log/a,file_attr /etc/passwd" {
		t.Fatalf("got %v", got)
	}
}

func TestAuditConnectAndFanout(t *testing.T) {
	a := testAssembler()
	for i := 0; i < 40; i++ {
		feed(a, 100+i, `1300|arch=c00000b7 syscall=203 success=no exit=-111 ppid=5 pid=10 auid=0 uid=0 ses=3 comm="nc" exe="/usr/bin/nc" key="vyrex-connect"`,
			fmt.Sprintf(`1306|saddr=0200%04X0A0000090000000000000000`, 1000+i))
	}
	out, _ := a.drain(time.Now())
	fan, conn := 0, 0
	for _, s := range out {
		switch s.Payload["action"] {
		case "connect":
			conn++
		case "connect_fanout":
			fan++
		}
	}
	if fan != 1 || conn != auditFanPorts || out[0].Payload["remote_ip"] != "10.0.0.9" || out[0].Payload["remote_port"] != 1000 {
		t.Fatalf("fanout %d, connections %d, first %v", fan, conn, out[0].Payload)
	}
}

func TestAuditIgnoresTheAgentItself(t *testing.T) {
	a := testAssembler()
	feed(a, 1, `1300|syscall=221 success=yes ppid=999 pid=10 uid=0 comm="osqueryi" exe="/usr/bin/osqueryi" key="vyrex-exec"`, `1309|argc=1 a0="osqueryi"`)
	if out, _ := a.drain(time.Now()); len(out) != 0 {
		t.Fatalf("got %v", out)
	}
}

func TestAuditUserRecords(t *testing.T) {
	a := testAssembler()
	a.add(1123, `audit(1766170000.100:9): pid=44 uid=1000 auid=1000 ses=2 msg='cwd="/home/u" cmd=636174202F6574632F736861646F77 exe="/usr/bin/sudo" terminal=pts/0 res=success'`)
	a.add(1100, `audit(1766170000.200:10): pid=45 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:authentication acct="root" exe="/usr/sbin/sshd" hostname=10.0.0.9 addr=10.0.0.9 terminal=ssh res=failed'`)
	out, _ := a.drain(time.Now())
	if len(out) != 2 || out[0].Payload["cmdline"] != "cat /etc/shadow" || out[0].Payload["action"] != "sudo" {
		t.Fatalf("got %v", out)
	}
	if p := out[1].Payload; p["success"] != false || p["account"] != "root" || p["remote_ip"] != "10.0.0.9" {
		t.Fatalf("got %v", p)
	}
}

func TestAuditRecordParserSurvivesGarbage(t *testing.T) {
	for _, s := range []string{"", "audit(", "audit(1:", "audit(1.2:3", "audit(x:y): a=b", `audit(1.2:3): a="unterminated`, `audit(1.2:3): msg='a=`, "audit(1.2:3): ===", "audit(1.2:3): \x00\x1d="} {
		_, _ = parseAuditRecord(1300, s)
	}
	a := testAssembler()
	feed(a, 5, `1309|argc=99999999 a0="x"`, `1306|saddr=02`, `1302|name=`)
	a.drain(time.Now().Add(time.Hour))
}

func TestRawSocketsAndBPFPrograms(t *testing.T) {
	a := testAssembler()
	sc := func(key, a0, a1 string) string {
		return fmt.Sprintf(`1300|arch=c00000b7 syscall=198 success=yes exit=3 a0=%s a1=%s a2=ff ppid=5 pid=10 uid=0 ses=1 comm="x" exe="/usr/bin/x" key="vyrex-%s"`, a0, a1, key)
	}
	feed(a, 1, sc("raw_socket", "2", "80003"))
	feed(a, 2, sc("raw_socket", "11", "3"))
	feed(a, 3, sc("bpf_load", "5", "ffffd1"))
	feed(a, 4, sc("bpf_load", "5", "ffffe2")) // the same program again, with its argument elsewhere
	out, _ := a.drain(time.Now())
	var got []string
	for _, s := range out {
		got = append(got, fmt.Sprint(s.Payload["action"], " ", s.Payload["family"]))
	}
	if strings.Join(got, ",") != "raw_socket inet,raw_socket packet,bpf_load <nil>" {
		t.Fatalf("got %v", got)
	}
	// Only SOCK_RAW has both low bits: stream 1, datagram 2, seqpacket 5, with any flags on top.
	for typ, want := range map[uint32]bool{3: true, 0x80803: true, 1: false, 0x80802: false, 5: false} {
		for _, r := range auditSyscallRules(auditSyscalls{arch: 1, number: map[string]int{"socket": 198}}, 1) {
			for _, f := range r.fields {
				if f.field == audFieldArg0+1 && (f.op != audOpBitTest || (typ&f.value == f.value) != want) {
					t.Errorf("type %x: %v", typ, f)
				}
			}
		}
	}
}

func TestAuditRuleEncoding(t *testing.T) {
	r := auditRule{flags: audFilterExit, action: audAlways, syscalls: []int{221, 33}, fields: []auditField{eq(audFieldArch, 0xC00000B7), auditKey("exec")}}
	b, ne := r.encode(), binary.NativeEndian
	if auditRuleSize != 1040 || len(b) != 1040+len("vyrex-exec") || string(b[1040:]) != "vyrex-exec" {
		t.Fatalf("size %d", len(b))
	}
	if ne.Uint32(b[12+4*6:]) != 1<<(221-192) || ne.Uint32(b[12+4:]) != 2 || ne.Uint32(b[8:]) != 2 {
		t.Fatal("syscall mask or field count")
	}
	if ne.Uint32(b[12+512:]) != 0xC00000B7 || ne.Uint32(b[12+512+4:]) != 10 || ne.Uint32(b[1036:]) != 10 {
		t.Fatal("values")
	}
}

func TestAuditWatchExpansion(t *testing.T) {
	d := t.TempDir()
	for _, u := range []string{"a", "b"} {
		if err := os.MkdirAll(filepath.Join(d, u, ".ssh"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	w := auditWatches([]string{d + "/*/.ssh", d + "/*/.netrc", d + "/nowhere/x"}, []string{d})
	var own []auditWatch
	for _, x := range w { // the home dotfiles of the machine running the test are not the subject
		if strings.HasPrefix(x.path, d) {
			own = append(own, x)
		}
	}
	w = own
	if len(w) != 5 {
		t.Fatalf("got %v", w)
	}
	if !w[0].dir || w[2].dir || w[4].rule().key() != "vyrex-write" {
		t.Fatalf("got %v", w)
	}
}

func TestLineageNamesCannotBeBorrowed(t *testing.T) {
	for _, c := range []struct {
		exe, cmd, want string
	}{
		{"/usr/bin/dpkg", "dpkg -i x", "dpkg"},
		{"/tmp/dpkg", "dpkg -i x", "unpackaged"},
		{"/usr/bin/../../tmp/dpkg", "dpkg", "unpackaged"},
		{"/usr/bin/python3.11", "/usr/bin/python3 /usr/bin/unattended-upgrade", "unattended-upgrade"},
		{"/usr/bin/perl", "/usr/bin/perl -w /usr/sbin/dpkg-preconfigure --apt", "dpkg-preconfigure"},
		{"/usr/bin/dash", "sh /tmp/dpkg", "dash"},
		{"/usr/bin/dash", "sh -c id /usr/bin/dpkg", "dash"},
		{"/usr/bin/bash", "-bash", "bash"},
		{"", "", "kthreadd"},
	} {
		if got := lineageName(procInfo{name: "kthreadd", exe: c.exe, cmdline: c.cmd}); got != c.want {
			t.Errorf("%s %q: got %q, want %q", c.exe, c.cmd, got, c.want)
		}
	}
}

// The first thing a careful intruder does: turn auditing off, throttle it, or drop the rules.
func TestAuditTamperingIsReportedAndRepairAsked(t *testing.T) {
	session := ` auid=0 ses=7 res=1`
	for rec, want := range map[string]string{
		`op=set audit_enabled=0 old=1` + session:                                "audit_disabled",
		`op=set audit_enabled=2 old=1` + session:                                "audit_locked",
		`op=set audit_rate_limit=1 old=0` + session:                             "rate_limited",
		`op=remove_rule key="vyrex-exec" list=4` + session:                      "rules_removed",
		`op=set audit_enabled=1 old=0 auid=4294967295 res=1`:                    "", // what the agent does itself
		`op=set audit_backlog_wait_time=0 old=60000` + session:                  "",
		`op=add_rule key="vyrex-exec" list=4 res=1`:                             "",
		`auid=4294967295 ses=4294967295 op=remove_rule key=(null) list=4 res=1`: "",
		`op=add_rule key="other" list=1` + session:                              "add_rule", // reported, not undone
	} {
		a := testAssembler()
		a.add(1305, "audit(1766170000.100:9): "+rec)
		a.add(1305, "audit(1766170000.150:10): "+rec) // "auditctl -D" is one record per rule
		out, _ := a.drain(time.Now())
		asked := len(a.tampered) == 1
		switch {
		case want == "" && (len(out) != 0 || asked):
			t.Errorf("%s: expected silence, got %v", rec, out)
		case want == "add_rule" && (len(out) != 1 || asked || out[0].Payload["action"] != "audit_config"):
			t.Errorf("%s: got %v, repair %v", rec, out, asked)
		case want != "" && want != "add_rule" && (len(out) != 1 || !asked ||
			out[0].Payload["action"] != "sensor_tamper" || out[0].Payload["operation"] != want || out[0].Payload["session"] != 7):
			t.Errorf("%s: got %v, repair %v", rec, out, asked)
		}
	}
}

func TestADeletedDirectoryBringsItsWatchBackWithoutAnAlarm(t *testing.T) {
	a := testAssembler()
	a.add(1305, `audit(1766170000.100:9): op=remove_rule dir="/home/eve/.ssh" key="vyrex-write" list=4 res=1`)
	if out, _ := a.drain(time.Now()); len(out) != 0 || len(a.tampered) != 0 || len(a.unwatched) != 1 {
		t.Fatalf("got %v, tampered %d, unwatched %d", out, len(a.tampered), len(a.unwatched))
	}
}

func TestOnlyTheIgnoreRulesNameTheAgentsProcess(t *testing.T) {
	n := 0
	for _, r := range auditSyscallRules(auditSyscalls{arch: 1, number: map[string]int{"execve": 221}}, 4711) {
		if r.namesProcess(4711) {
			n++
			b := r.encode()
			if loadedForm(b)[0] != b[0]&^audFilterPrepend || b[0]&audFilterPrepend == 0 {
				t.Errorf("%v: the kernel stores the rule without the prepend flag", r)
			}
		}
	}
	if n != 2 {
		t.Fatalf("%d rules name the process, want 2 (itself and its children)", n)
	}
}

type holdingCollector struct{ closed bool }

func (*holdingCollector) Name() string            { return "holding" }
func (*holdingCollector) Interval() time.Duration { return time.Hour }
func (*holdingCollector) Collect(context.Context) ([]Sample, error) {
	return nil, nil
}
func (h *holdingCollector) Final() []Sample {
	return []Sample{{Kind: "process_event", Payload: map[string]any{"cmdline": "systemctl stop vyrex-agent"}}}
}
func (h *holdingCollector) Close() { h.closed = true }

func TestTheCommandThatStopsTheAgentIsStillSent(t *testing.T) {
	sh := &Shipper{ch: make(chan Envelope, 4)}
	h := &holdingCollector{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	newScheduler(newFactory(Config{AgentID: "a", HostID: "h"}), sh, slog.New(slog.NewTextHandler(io.Discard, nil)), h).Run(ctx)
	if len(sh.ch) != 1 || !h.closed {
		t.Fatalf("%d events sent, closed %v", len(sh.ch), h.closed)
	}
}
