package main

// Tests of the actions that undo themselves (block.go, pause.go, timed.go), standing orders
// (reflex.go) and file rollback (mend.go). Commands are signed and go through Responder.handle,
// as in production. nft and /proc are stand-ins here; the real kernel is tested by
// scripts/lab/isolate-lab.sh (defend_lab_test.go).

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"context"
	"crypto/ed25519"
)

// tableNft keeps whatever table the script defines, like the kernel would.
type tableNft struct {
	table  string
	refuse bool
	lie    bool // accepts the script and does nothing
	loads  int
}

func (f *tableNft) run(stdin string, args ...string) (string, error) {
	switch a := strings.Join(args, " "); a {
	case "--version":
		return "nftables v1.0.9", nil
	case "-f -":
		if f.refuse {
			return "Error: Operation not permitted", errors.New("exit 1")
		}
		f.loads++
		if !f.lie {
			_, f.table, _ = strings.Cut(stdin, "delete table inet "+blockTable+"\n")
		}
		return "", nil
	case "list tables":
		if f.refuse {
			return "", errors.New("Operation not permitted")
		}
		return "", nil
	case "list table inet " + blockTable:
		if f.table == "" {
			return "", errors.New("No such file or directory")
		}
		return f.table, nil
	default:
		return "", errors.New("unexpected nft " + a)
	}
}

// standInProc is a /proc whose processes stop and wake when they are signalled.
type standInProc struct {
	t    *testing.T
	dir  string
	sent []string
}

func (f *standInProc) write(pid int, name, content string) {
	d := filepath.Join(f.dir, fmt.Sprint(pid))
	if err := os.MkdirAll(d, 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, name), []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *standInProc) add(pid int, name string, state byte, start, session, uid int) {
	f.write(pid, "stat", fmt.Sprintf("%d (%s) %c 1 1 1 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 %d 1000 1", pid, name, state, start))
	f.write(pid, "sessionid", fmt.Sprint(session))
	f.write(pid, "loginuid", fmt.Sprint(uid))
}

func (f *standInProc) kill(pid int, sig syscall.Signal) error {
	p := filepath.Join(f.dir, fmt.Sprint(pid), "stat")
	b, err := os.ReadFile(p)
	if err != nil {
		return syscall.ESRCH
	}
	s, state := string(b), ") T "
	if sig == syscall.SIGCONT {
		state = ") S "
	}
	i := strings.LastIndex(s, ")")
	f.sent = append(f.sent, fmt.Sprintf("%d:%d", pid, sig))
	return os.WriteFile(p, []byte(s[:i]+state+s[i+4:]), 0o644)
}

func (f *standInProc) state(pid int) string {
	b, _ := os.ReadFile(filepath.Join(f.dir, fmt.Sprint(pid), "stat"))
	_, rest, _ := strings.Cut(string(b), ") ")
	return rest[:1]
}

type defender struct {
	*harness
	nft  *tableNft
	proc *standInProc
	at   time.Time
	id   int
}

func newDefender(t *testing.T) *defender {
	d := &defender{harness: newHarness(t), nft: &tableNft{}, at: time.Now()}
	d.proc = &standInProc{t: t, dir: t.TempDir()}
	d.again()
	return d
}

// again is an agent restart: a new Responder over the same state directory.
func (d *defender) again() {
	d.restart()
	d.r.now = func() time.Time { return d.at }
	allow := allowSet{V4: []string{"10.0.0.5"}, Resolvers: []string{"10.0.0.53"}}
	own := []net.Addr{&net.IPNet{IP: net.ParseIP("10.0.0.20"), Mask: net.CIDRMask(24, 32)}}
	d.r.blocker = &blocker{nft: d.nft.run, guard: func(ip net.IP) (string, error) {
		return neededAddress(ip, allow, own, []net.IP{net.ParseIP("10.0.0.1")}, d.r.cfg.NeverBlock), nil
	}}
	passwd := filepath.Join(d.proc.dir, "passwd")
	_ = os.WriteFile(passwd, []byte("root:x:0:0::/root:/bin/sh\nmallory:x:1001:1001::/h:/bin/sh\nbackup:x:34:34::/b:/bin/sh\n"), 0o644)
	d.r.freezer = &freezer{proc: d.proc.dir, kill: d.proc.kill, self: 900, never: d.r.cfg.NeverPause, users: newUserNames(passwd)}
	d.r.sensing = true
	d.r.cfg.HuntEnabled = true
	d.r.look = func(string) (string, error) { return "/usr/bin/here", nil }
	d.r.decoys = &decoySet{files: map[string]decoy{"/home/deploy/.aws/credentials": {Kind: "aws"}}}
}

func (d *defender) do(action string, params map[string]any) report {
	d.id++
	d.r.handle(d.cmd(1000+d.id, func(p *commandPayload) {
		p.ActionType, p.Params, p.IssuedAt = action, params, d.at.UTC().Format(time.RFC3339Nano)
	}))
	return d.last()
}

func TestBlockIsLoadedReadBackAndEndsByItself(t *testing.T) {
	d := newDefender(t)
	expect(t, d.do("ip_block", map[string]any{"address": "203.0.113.5", "minutes": 30}), "completed", "blocked 203.0.113.5")
	for _, want := range []string{"203.0.113.5 timeout 1800s", "hook input", "hook output", "hook forward", "ip saddr @v4 drop", "ip daddr @v4 drop", "flags timeout"} {
		if !strings.Contains(d.nft.table, want) {
			t.Errorf("table lacks %q:\n%s", want, d.nft.table)
		}
	}
	if strings.Contains(d.nft.table, "established") {
		t.Error("an open connection would survive the block")
	}
	// A second address and an IPv6 one share the table; the first keeps its own remaining time.
	d.at = d.at.Add(10 * time.Minute)
	expect(t, d.do("ip_block", map[string]any{"address": "2001:db8::7", "minutes": 60}), "completed", "2001:db8::7")
	if !strings.Contains(d.nft.table, "203.0.113.5 timeout 1200s") || !strings.Contains(d.nft.table, "2001:db8::7 timeout 3600s") {
		t.Fatalf("both blocks should be in the table:\n%s", d.nft.table)
	}
	d.at = d.at.Add(21 * time.Minute)
	d.r.endDue()
	if strings.Contains(d.nft.table, "203.0.113.5") || !strings.Contains(d.nft.table, "2001:db8::7") {
		t.Fatalf("only the first block should have ended:\n%s", d.nft.table)
	}
	d.at = d.at.Add(time.Hour)
	d.r.endDue()
	if d.nft.table != "" {
		t.Fatalf("the last block should take the table with it, got:\n%s", d.nft.table)
	}
	if n := len(d.r.outbox.notes); n != 2 || d.r.outbox.notes[0].Body["how"] != "expired" {
		t.Fatalf("the server should be told of both ends, got %v", d.r.outbox.notes)
	}
}

func TestBlockRefusesWhatTheHostNeeds(t *testing.T) {
	d := newDefender(t)
	d.r.cfg.NeverBlock = []string{"198.51.100.0/24", "192.0.2.77"}
	for addr, why := range map[string]string{
		"10.0.0.5": "VYREX server", "10.0.0.53": "DNS server", "10.0.0.20": "own address", "10.0.0.1": "default gateway",
		"127.0.0.1": "loopback", "::1": "loopback", "0.0.0.0": "one host", "255.255.255.255": "one host", "224.0.0.1": "multicast",
		"169.254.1.1": "link-local", "198.51.100.9": "never-block", "192.0.2.77": "never-block", "::ffff:10.0.0.5": "VYREX server",
		"203.0.113.0/24": "not a range", "evil.example": "not a range", "": "not a range", "1.2.3.4; flush ruleset": "not a range"} {
		expect(t, d.do("ip_block", map[string]any{"address": addr, "minutes": 5}), "failed", why)
	}
	for _, m := range []any{0, -5, 1441, "60", nil} {
		expect(t, d.do("ip_block", map[string]any{"address": "203.0.113.5", "minutes": m}), "failed", "minutes")
	}
	if d.nft.loads != 0 {
		t.Fatal("a refused block reached the firewall")
	}
}

func TestBlockNeverClaimsWhatTheKernelDoesNotHave(t *testing.T) {
	d := newDefender(t)
	d.nft.refuse = true
	expect(t, d.do("ip_block", map[string]any{"address": "203.0.113.5", "minutes": 5}), "failed", "nft refused")
	d.nft.refuse, d.nft.lie = false, true
	expect(t, d.do("ip_block", map[string]any{"address": "203.0.113.5", "minutes": 5}), "failed", "NOT blocked")
	if len(d.r.timed.items) != 0 {
		t.Fatal("a block that failed is recorded as in force")
	}
}

func TestBlockSurvivesARestartAndCanBeLifted(t *testing.T) {
	d := newDefender(t)
	d.do("ip_block", map[string]any{"address": "203.0.113.5", "minutes": 30})
	d.nft.table = "" // a reboot empties the firewall
	d.at = d.at.Add(10 * time.Minute)
	d.again()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d.r.watchTimed(ctx)
	if !strings.Contains(d.nft.table, "203.0.113.5 timeout 1200s") {
		t.Fatalf("the block should be back with the time it had left:\n%s", d.nft.table)
	}
	// A shorter second request does not shorten it.
	d.do("ip_block", map[string]any{"address": "203.0.113.5", "minutes": 1})
	if !strings.Contains(d.nft.table, "timeout 1200s") {
		t.Fatalf("a block in force was shortened:\n%s", d.nft.table)
	}
	expect(t, d.do("ip_unblock", map[string]any{"address": "203.0.113.5"}), "completed", "no longer blocking")
	if d.nft.table != "" {
		t.Fatal("still blocked")
	}
	expect(t, d.do("ip_unblock", map[string]any{"address": "203.0.113.5"}), "completed", "already ended")
	if len(d.r.outbox.notes) != 2 { // one note per request that asked for it
		t.Fatalf("both requests should be closed, got %v", d.r.outbox.notes)
	}
}

func TestIsolationCheckIgnoresBlocks(t *testing.T) {
	base := "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n}"
	own := "table inet vyrex_block {\n\tset v4 {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t\telements = { 203.0.113.5 timeout 30m }\n\t}\n}"
	if rulesetDigest(base) != rulesetDigest(own+"\n"+base) || rulesetDigest(base) != rulesetDigest(base+"\n"+own) {
		t.Error("a block that came or went would look like someone else changing the firewall")
	}
	if rulesetDigest(base) == rulesetDigest(base+"\ntable ip nat {\n}") {
		t.Error("a foreign table must still be noticed")
	}
}

func session(d *defender) {
	d.proc.add(100, "sshd", 'S', 10, 7, 1001)
	d.proc.add(101, "bash", 'S', 20, 7, 1001)
	d.proc.add(102, "my (odd) name", 'R', 30, 7, 1001)
	d.proc.add(103, "vi", 'T', 25, 7, 1001) // suspended by its owner before
	d.proc.add(200, "bash", 'S', 40, 8, 0)  // someone else
	d.proc.add(300, "cron", 'S', 5, noSession, noSession)
}

func TestPauseFreezesOneSessionAndWakesIt(t *testing.T) {
	d := newDefender(t)
	session(d)
	expect(t, d.do("session_pause", map[string]any{"session": 7, "user": "mallory", "minutes": 15}), "completed", "froze 3 process(es)")
	if got := strings.Join(d.proc.sent, " "); got != fmt.Sprintf("100:%d 101:%d 102:%d", syscall.SIGSTOP, syscall.SIGSTOP, syscall.SIGSTOP) {
		t.Fatalf("parents first, and only this session: %s", got)
	}
	if d.proc.state(200) != "S" || d.proc.state(300) != "S" {
		t.Fatal("another session or a service was touched")
	}
	// The agent restarts while the session is frozen, and its time passes meanwhile.
	d.at = d.at.Add(16 * time.Minute)
	d.proc.sent = nil
	d.proc.add(102, "other", 'S', 999, 9, 0) // that pid now belongs to a new process
	d.again()
	d.r.endDue()
	if got := strings.Join(d.proc.sent, " "); got != fmt.Sprintf("101:%d 100:%d", syscall.SIGCONT, syscall.SIGCONT) {
		t.Fatalf("children first, never a reused pid: %s", got)
	}
	if d.proc.state(103) != "T" {
		t.Fatal("a process its owner had stopped was woken")
	}
}

func TestPauseRefusals(t *testing.T) {
	d := newDefender(t)
	session(d)
	d.proc.add(900, "vyrex-agent", 'S', 1, 12, 0)
	d.proc.add(400, "bash", 'S', 50, 20, 1001)
	d.proc.add(401, "postgres", 'S', 51, 20, 1001)
	d.proc.add(500, "bash", 'S', 60, 21, 34)
	d.r.freezer.never = []string{"backup"}
	for _, c := range []struct {
		session any
		user    string
		why     string
	}{{float64(noSession), "", "services have none"}, {0, "", "services have none"}, {-1, "", "services have none"}, {"7", "", "services have none"},
		{7.5, "", "services have none"}, {99, "", "already ended"}, {7, "alice", "belongs to mallory"}, {12, "", "agent itself"},
		{20, "mallory", "runs a service (postgres"}, {21, "backup", "never-pause"}} {
		expect(t, d.do("session_pause", map[string]any{"session": c.session, "user": c.user, "minutes": 5}), "failed", c.why)
	}
	if len(d.proc.sent) != 0 {
		t.Fatalf("a refused pause sent signals: %v", d.proc.sent)
	}
}

func TestPauseThatFailsHalfwayLeavesNothingFrozen(t *testing.T) {
	d := newDefender(t)
	session(d)
	real := d.r.freezer.kill
	d.r.freezer.kill = func(pid int, sig syscall.Signal) error {
		if pid == 102 && sig == syscall.SIGSTOP {
			return syscall.EPERM
		}
		return real(pid, sig)
	}
	expect(t, d.do("session_pause", map[string]any{"session": 7, "minutes": 5}), "failed", "nothing is left frozen")
	if d.proc.state(100) != "S" || d.proc.state(101) != "S" {
		t.Fatal("processes stayed frozen")
	}
}

func TestPeerComesFromTheKernel(t *testing.T) {
	d := newDefender(t)
	session(d)
	d.proc.write(101, "environ", "SSH_CONNECTION=10.0.0.5 1 10.0.0.20 22\x00") // what the intruder would like us to block
	_ = os.MkdirAll(filepath.Join(d.proc.dir, "100", "fd"), 0o755)
	_ = os.Symlink("socket:[4242]", filepath.Join(d.proc.dir, "100", "fd", "4"))
	_ = os.MkdirAll(filepath.Join(d.proc.dir, "net"), 0o755)
	head := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	_ = os.WriteFile(filepath.Join(d.proc.dir, "net/tcp"), []byte(head+"   0: 1400000A:0016 057100CB:D431 01 0:0 0:0 0 0 0 4242 1\n"), 0o644)
	if got := d.r.freezer.Peer(7); got != "203.0.113.5" {
		t.Fatalf("got %q", got)
	}
	_ = os.WriteFile(filepath.Join(d.proc.dir, "net/tcp"), []byte(head), 0o644)
	_ = os.WriteFile(filepath.Join(d.proc.dir, "net/tcp6"), []byte(head+"   0: 0:0016 0000000000000000FFFF0000057100CB:D431 01 0:0 0:0 0 0 0 4242 1\n"), 0o644)
	if got := d.r.freezer.Peer(7); got != "203.0.113.5" {
		t.Fatalf("mapped address: got %q", got)
	}
	if got := d.r.freezer.Peer(8); got != "" {
		t.Fatalf("a session without sshd has no peer, got %q", got)
	}
}

func touch(d *defender) Sample {
	return Sample{Kind: "audit_event", At: d.at, Payload: map[string]any{"action": "decoy_touched", "path": "/home/deploy/.aws/credentials",
		"exe": "/usr/bin/cat", "session": 7, "login_user": "mallory", "login_ip": "203.0.113.5"}}
}

func order(d *defender, change map[string]any) map[string]any {
	p := map[string]any{"trigger": "decoy_touched", "do": []any{"session_pause", "ip_block"}, "minutes": 15,
		"until": d.at.Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339)}
	for k, v := range change {
		p[k] = v
	}
	return p
}

func TestStandingOrderActsWithoutTheServer(t *testing.T) {
	d := newDefender(t)
	session(d)
	d.r.See(touch(d))
	if d.nft.table != "" || len(d.proc.sent) != 0 {
		t.Fatal("acted without an order")
	}
	expect(t, d.do("reflex_arm", order(d, nil)), "completed", "standing order in force until")
	d.again()                             // the order survives a restart, and is verified again
	d.r.cfg.APIURL = "http://127.0.0.1:1" // the server is gone
	d.r.See(touch(d))
	if !strings.Contains(d.nft.table, "203.0.113.5") || d.proc.state(101) != "T" {
		t.Fatalf("the order should have blocked the source and frozen the session: %q %s", d.nft.table, d.proc.state(101))
	}
	if n := d.r.outbox.notes; len(n) != 1 || n[0].Kind != "reflex" {
		t.Fatalf("the use of the order must wait to be reported, got %v", n)
	}
	d.at = d.at.Add(16 * time.Minute)
	d.r.endDue()
	if d.nft.table != "" || d.proc.state(101) != "S" {
		t.Fatal("the reaction did not undo itself")
	}
	if n := d.r.outbox.notes; len(n) != 3 || n[1].Kind != "ended" || !strings.HasPrefix(n[1].Body["ref"].(string), "order-") {
		t.Fatalf("each end must be reported under the order's own reference, got %v", n)
	}
}

func TestStandingOrderLimits(t *testing.T) {
	d := newDefender(t)
	session(d)
	for _, c := range []struct {
		change map[string]any
		why    string
	}{{map[string]any{"do": []any{"process_kill"}}, "only actions that undo themselves"}, {map[string]any{"do": []any{"ip_block", "network_isolate"}}, "only actions that undo themselves"},
		{map[string]any{"do": []any{}}, "at least one action"}, {map[string]any{"trigger": "anything"}, "cannot watch for"}, {map[string]any{"minutes": 61}, "1 to 60"},
		{map[string]any{"until": d.at.Add(90 * 24 * time.Hour).Format(time.RFC3339)}, "within 31 days"}, {map[string]any{"until": "never"}, "end date"},
		{map[string]any{"until": d.at.Add(-time.Hour).Format(time.RFC3339)}, "already ended"}} {
		expect(t, d.do("reflex_arm", order(d, c.change)), "failed", c.why)
	}
	d.do("reflex_arm", order(d, nil))
	for i := 0; i < 5; i++ {
		d.r.See(touch(d))
	}
	last := d.r.outbox.notes
	if len(last) != 0 { // the test API takes every note
		t.Fatalf("notes left: %v", last)
	}
	if n := len(d.r.timed.items["ip_block 203.0.113.5"].Refs); n != maxReflexPerHour {
		t.Fatalf("used %d times in an hour, the limit is %d", n, maxReflexPerHour)
	}
	armed := d.id + 1000
	expect(t, d.do("reflex_disarm", map[string]any{"order": 1}), "completed", "was not in force")
	d.at = d.at.Add(8 * 24 * time.Hour)
	d.r.endDue()
	d.r.See(touch(d))
	if d.nft.table != "" {
		t.Fatal("an order acted after its end date")
	}
	expect(t, d.do("reflex_disarm", map[string]any{"order": armed}), "completed", "no longer in force")
	if d.again(); len(d.r.reflex.orders) != 0 {
		t.Fatal("an order that was ended came back after a restart")
	}
}

func TestStoredOrderIsVerifiedAgain(t *testing.T) {
	d := newDefender(t)
	d.do("reflex_arm", order(d, nil))
	path := filepath.Join(d.cfg.StateDir, "standing-orders.json")
	raw, _ := os.ReadFile(path)
	var saved []standingOrder
	_ = json.Unmarshal(raw, &saved)
	saved[0].SignedPayload = strings.Replace(saved[0].SignedPayload, `"minutes":15`, `"minutes":60`, 1)
	raw, _ = json.Marshal(saved)
	_ = os.WriteFile(path, raw, 0o600)
	d.again()
	if len(d.r.reflex.orders) != 0 {
		t.Fatal("an order changed on disk is in force")
	}
	// The same words signed by a stranger, or addressed to another host, are not an order either.
	_, other, _ := ed25519.GenerateKey(nil)
	p := commandPayload{ActionID: 5, AgentID: "agent-001", ActionType: "reflex_arm", Params: order(d, nil), Nonce: "n"}
	body, _ := json.Marshal(p)
	saved[0] = standingOrder{SignedPayload: string(body), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(other, body))}
	raw, _ = json.Marshal(saved)
	_ = os.WriteFile(path, raw, 0o600)
	d.again()
	if len(d.r.reflex.orders) != 0 {
		t.Fatal("an order signed by a stranger is in force")
	}
}

func TestOrderThatCouldNeverActIsRefused(t *testing.T) {
	d := newDefender(t)
	d.r.sensing = false
	expect(t, d.do("reflex_arm", order(d, nil)), "failed", "does not run the kernel sensor")
	d.r.sensing, d.r.decoys = true, &decoySet{}
	expect(t, d.do("reflex_arm", order(d, nil)), "failed", "no decoy in place")
}

func TestLoginAddressFollowsTheSession(t *testing.T) {
	d := newDefender(t)
	users := newUserNames(filepath.Join(d.proc.dir, "passwd"))
	got := make(chan Sample, 1)
	a := newAuditAssembler(users, nil, map[int]string{56: "openat"}, 999, slog.New(slog.NewTextHandler(io.Discard, nil)))
	a.decoys, a.urgent = d.r.decoys, func(s Sample) { got <- s }
	a.add(1112, `audit(1766170000.100:1): pid=100 uid=0 auid=1001 ses=7 msg='op=login id=1001 exe="/usr/sbin/sshd" hostname=203.0.113.5 addr=203.0.113.5 terminal=/dev/pts/0 res=success'`)
	a.add(audSyscall, `audit(1766170001.100:2): arch=c000003e syscall=56 success=yes exit=3 a0=0 a1=0 a2=0 a3=0 items=1 ppid=101 pid=150 auid=1001 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=7 comm="cat" exe="/usr/bin/cat" key="`+auditKeyPrefix+`read"`)
	a.add(audPath, `audit(1766170001.100:2): item=0 name="/home/deploy/.aws/credentials" inode=1 dev=fe:01 mode=0100600 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL`)
	a.add(audEOE, `audit(1766170001.100:2): `)
	select {
	case s := <-got:
		if s.Payload["login_ip"] != "203.0.113.5" || s.Payload["login_user"] != "mallory" || s.Payload["session"] != 7 {
			t.Fatalf("got %v", s.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a decoy touch was not passed on at once")
	}
}

func mendAgent(t *testing.T) (*defender, string) {
	d := newDefender(t)
	real, err := filepath.EvalSymlinks(t.TempDir()) // the Mac's temp folder is itself behind a link
	if err != nil {
		t.Fatal(err)
	}
	etc := filepath.Join(real, "sudoers.d")
	_ = os.MkdirAll(etc, 0o755)
	_ = os.WriteFile(filepath.Join(etc, "ops"), []byte("%ops ALL=(ALL) ALL\n"), 0o440)
	_ = os.WriteFile(filepath.Join(etc, "big"), make([]byte, mendMaxBytes+1), 0o600)
	d.cfg.MendPaths = []string{etc}
	d.again()
	return d, etc
}

func sum(t *testing.T, p string) string {
	k, err := look(p)
	if err != nil {
		t.Fatal(err)
	}
	return k.SHA256
}

func overwrite(p, s string) {
	_ = os.Chmod(p, 0o600)
	_ = os.WriteFile(p, []byte(s), 0o600)
}

func TestRollbackRestoresTheKnownGoodFile(t *testing.T) {
	d, etc := mendAgent(t)
	ops, good := filepath.Join(etc, "ops"), ""
	good = sum(t, ops)
	overwrite(ops, "%ops ALL=(ALL) NOPASSWD: ALL\n")
	bad := sum(t, ops)
	d.again() // the changed file must not become "known good" because the agent restarted
	expect(t, d.do("file_rollback", map[string]any{"path": ops, "bad_sha256": good}), "failed", "not the version that was approved")
	expect(t, d.do("file_rollback", map[string]any{"path": ops}), "failed", "not the version that was approved")
	expect(t, d.do("file_rollback", map[string]any{"path": ops, "bad_sha256": bad}), "completed", "restored")
	info, _ := os.Stat(ops)
	if sum(t, ops) != good || info.Mode().Perm() != 0o440 {
		t.Fatalf("not restored: %s %v", sum(t, ops), info.Mode())
	}
	expect(t, d.do("rollback_undo", map[string]any{"path": ops}), "completed", "as it was before")
	if sum(t, ops) != bad {
		t.Fatal("undo did not bring the replaced version back")
	}
	// "That change was ours": it becomes the known-good version, and only that version.
	expect(t, d.do("baseline_accept", map[string]any{"path": ops, "sha256": good}), "failed", "not the version that was approved")
	expect(t, d.do("baseline_accept", map[string]any{"path": ops, "sha256": bad}), "completed", "known-good")
	expect(t, d.do("file_rollback", map[string]any{"path": ops, "bad_sha256": bad}), "completed", "already is")
}

func TestRollbackOfAddedAndDeletedFiles(t *testing.T) {
	d, etc := mendAgent(t)
	door := filepath.Join(etc, "zz-door")
	overwrite(door, "mallory ALL=(ALL) NOPASSWD: ALL\n")
	bad := sum(t, door)
	expect(t, d.do("file_rollback", map[string]any{"path": door, "bad_sha256": bad}), "completed", "removed")
	if sum(t, door) != fileAbsent {
		t.Fatal("the added file is still there")
	}
	expect(t, d.do("rollback_undo", map[string]any{"path": door}), "completed", "as it was before")
	if sum(t, door) != bad {
		t.Fatal("the evidence was lost")
	}
	ops := filepath.Join(etc, "ops")
	good := sum(t, ops)
	_ = os.Remove(ops)
	expect(t, d.do("file_rollback", map[string]any{"path": ops, "bad_sha256": fileAbsent}), "completed", "restored")
	if sum(t, ops) != good {
		t.Fatal("the deleted file was not restored")
	}
}

func TestRollbackRefusals(t *testing.T) {
	d, etc := mendAgent(t)
	link := filepath.Join(etc, "link")
	_ = os.Symlink("/etc/passwd", link)
	side := filepath.Join(filepath.Dir(etc), "side")
	_ = os.Symlink(etc, side)
	big := filepath.Join(etc, "big")
	overwrite(big, "small now")
	for path, why := range map[string]string{"/etc/passwd": "MEND_PATHS", etc + "/../x": "full path", "ops": "full path", "": "full path",
		link: "not a regular file", side + "/ops": "MEND_PATHS", etc + "/none/x": "missing or reached through a link", big: "people must restore"} {
		h := fileAbsent
		if path == big {
			h = sum(t, big)
		}
		expect(t, d.do("file_rollback", map[string]any{"path": path, "bad_sha256": h}), "failed", why)
	}
	d.r.mender = nil
	expect(t, d.do("file_rollback", map[string]any{"path": etc + "/ops", "bad_sha256": "x"}), "failed", "keeps no copies")
}

func TestKillChecksWhoHasThePid(t *testing.T) {
	d := newDefender(t)
	for _, pid := range []int{1, 0, -1, os.Getpid()} {
		expect(t, d.do("process_kill", map[string]any{"pid": pid}), "failed", "refusing to kill")
	}
	expect(t, d.do("process_kill", map[string]any{"pid": 999999, "exe": "/tmp/miner"}), "failed", "nothing was killed")
}

func TestDrillOnlyUsesTheDocumentationNetwork(t *testing.T) {
	d := newDefender(t)
	var sent []Sample
	d.r.emit = func(s Sample) { sent = append(sent, s) }
	expect(t, d.do("drill", map[string]any{"drill_id": 3, "address": "203.0.113.5"}), "failed", "192.0.2.0/24")
	expect(t, d.do("drill", map[string]any{"drill_id": 3, "address": "192.0.2.44"}), "completed", "sent")
	if len(sent) != 1 || sent[0].Payload["action"] != "defense_drill" || sent[0].Payload["remote_ip"] != "192.0.2.44" {
		t.Fatalf("got %v", sent)
	}
}

func TestNotesWaitForTheServerAndKeepTheirOrder(t *testing.T) {
	d := newDefender(t)
	var mu sync.Mutex
	var paths []string
	code := http.StatusServiceUnavailable
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if code == http.StatusOK {
			paths = append(paths, r.URL.Path)
		}
		w.WriteHeader(code)
	}))
	defer api.Close()
	d.r.cfg.APIURL = api.URL
	d.r.outbox.add("reflex", map[string]any{"order": 1})
	d.r.outbox.add("ended", map[string]any{"ref": "x"})
	d.r.flushNotes()
	d.again()
	d.r.cfg.APIURL = api.URL
	if len(d.r.outbox.notes) != 2 {
		t.Fatal("notes were lost while the server was down")
	}
	mu.Lock()
	code = http.StatusOK
	mu.Unlock()
	d.r.flushNotes()
	if strings.Join(paths, " ") != "/v1/agents/agent-001/reflex /v1/agents/agent-001/ended" || len(d.r.outbox.notes) != 0 {
		t.Fatalf("got %v, left %v", paths, d.r.outbox.notes)
	}
}

// The sensor and the command loop both send notes. When both sent at once, each removed "the first
// note" afterwards, and the second removal threw away a note nobody had sent.
func TestTwoSendersAtOnceLoseNothing(t *testing.T) {
	d := newDefender(t)
	var mu sync.Mutex
	got := map[string]int{}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Ref string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		time.Sleep(2 * time.Millisecond) // a network, so that the two overlap
		mu.Lock()
		got[body.Ref]++
		mu.Unlock()
	}))
	defer api.Close()
	d.r.cfg.APIURL = api.URL
	const n = 60
	var senders sync.WaitGroup
	for s := range 2 {
		senders.Add(1)
		go func() {
			defer senders.Done()
			for i := range n / 2 {
				d.r.outbox.add("ended", map[string]any{"ref": fmt.Sprintf("%d-%d", s, i)})
				d.r.flushNotes()
			}
		}()
	}
	senders.Wait()
	d.r.flushNotes()
	mu.Lock()
	defer mu.Unlock()
	if len(got) != n || len(d.r.outbox.notes) != 0 {
		t.Fatalf("%d of %d notes arrived, %d left", len(got), n, len(d.r.outbox.notes))
	}
	for ref, times := range got {
		if times != 1 {
			t.Fatalf("note %s was sent %d times", ref, times)
		}
	}
}

// The server signs again nothing it already sent, so a result lost on the way must be sent again,
// and the command itself, delivered a second time, must not run twice.
func TestResultLostOnTheWayIsSentAgain(t *testing.T) {
	d := newDefender(t)
	up := d.r.cfg.APIURL
	d.r.cfg.APIURL = "http://127.0.0.1:1"
	c := d.cmd(1234567, nil)
	d.r.handle(c)
	d.r.handle(c)
	if n := len(d.r.outbox.notes); d.targetExists() || n != 1 {
		t.Fatalf("still there: %v, results kept: %d", d.targetExists(), n)
	}
	d.again()
	d.r.cfg.APIURL = up
	d.r.flushNotes()
	if len(d.reports) != 1 || d.reports[0].ActionID != "1234567" || d.reports[0].Status != "completed" || len(d.r.outbox.notes) != 0 {
		t.Fatalf("got %+v, left %v", d.reports, d.r.outbox.notes)
	}
}

func TestTheHostSaysWhatItCannotDo(t *testing.T) {
	d := newDefender(t)
	if err := os.MkdirAll(filepath.Join(d.proc.dir, "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := d.r.cannot(); got != "session_pause=this kernel keeps no login session numbers" {
		t.Fatalf("without session numbers: %q", got)
	}
	if err := os.WriteFile(filepath.Join(d.proc.dir, "self", "sessionid"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	works := d.r.blocker.nft
	for _, c := range []struct{ fails, want string }{{"", ""}, {"--version", "ip_block=nft is not installed;network_isolate=nft is not installed"},
		{"list", "ip_block=no right to change the firewall;network_isolate=no right to change the firewall"}} {
		d.r.cannotAt = time.Time{}
		d.r.blocker.nft = func(in string, args ...string) (string, error) {
			if len(args) > 0 && args[0] == c.fails {
				return "", errors.New("no")
			}
			return "", nil
		}
		if got := d.r.cannot(); got != c.want {
			t.Errorf("%q fails: got %q, want %q", c.fails, got, c.want)
		}
	}
	// Looked up again after ten minutes, not at every poll.
	d.r.blocker.nft = works
	if got := d.r.cannot(); !strings.HasPrefix(got, "ip_block=") {
		t.Errorf("looked up again too soon: %q", got)
	}
	d.at = d.at.Add(11 * time.Minute)
	d.r.blocker.nft = func(string, ...string) (string, error) { return "", nil }
	if got := d.r.cannot(); got != "" {
		t.Errorf("never looked up again: %q", got)
	}
	// What is missing on this host is said too, before two people approve it.
	d.r.cannotAt = time.Time{}
	d.r.look = func(string) (string, error) { return "", errors.New("not found") }
	if got := d.r.cannot(); got != "user_disable=usermod is not installed;hunt_osquery=osquery is not installed" {
		t.Errorf("missing programs: %q", got)
	}
	d.r.cannotAt, d.r.cfg.HuntEnabled = time.Time{}, false
	if got := d.r.cannot(); !strings.Contains(got, "hunt=hunts are switched off on this host") {
		t.Errorf("hunts off: %q", got)
	}
}
