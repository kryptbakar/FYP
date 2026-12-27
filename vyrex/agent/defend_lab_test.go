//go:build nftlab

package main

// Real-kernel test of the actions VYREX may take by itself, run by scripts/lab/isolate-lab.sh in
// the same privileged container as the isolation test: ip_block against real addresses, with the
// agent's record deleted so that only the kernel can end it, and session_pause on a real login
// session with real signals.

import (
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func labResponder(t *testing.T) *Responder {
	t.Helper()
	dir := os.Getenv("LAB_AGENT_DIR")
	if dir == "" {
		t.Skip("set LAB_AGENT_DIR")
	}
	r, err := newResponder(Config{AgentID: "lab-agent", HuntEnabled: true, APIURL: "http://labserver:8000", IngestURL: "https://labserver:8443/v1/telemetry",
		StateDir: t.TempDir(), ServerPubKey: filepath.Join(dir, "cmd.pub.b64"), CommandTTL: 15 * time.Minute}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRealBlockCutsOneAddressAndTheKernelEndsIt(t *testing.T) {
	r := labResponder(t)
	before, _ := execNft("", "-s", "list", "ruleset")
	target, other := "9.9.9.9:443", "1.1.1.1:443"
	if !reachable(target) || !reachable(other) {
		t.Fatal("control: the outside addresses are not reachable before the block")
	}
	open, err := net.DialTimeout("tcp", target, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	if ok, why := r.block(map[string]any{"address": "labserver", "minutes": float64(1)}, "0"); ok {
		t.Fatal("a name was accepted: " + why)
	}
	server, _ := net.LookupIP("labserver")
	if ok, why := r.block(map[string]any{"address": server[0].String(), "minutes": float64(1)}, "0"); ok || !strings.Contains(why, "VYREX server") {
		t.Fatalf("blocking the VYREX server must be refused, got %v %s", ok, why)
	}
	ok, out := r.block(map[string]any{"address": "9.9.9.9", "minutes": float64(1)}, "1")
	if !ok {
		t.Fatal(out)
	}
	began := time.Now()
	if reachable(target) {
		t.Error("the blocked address still answers new connections")
	}
	_ = open.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = open.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	if _, err := open.Read(make([]byte, 1)); err == nil {
		t.Error("the connection that was already open still works")
	}
	if !reachable(other) {
		t.Error("another address was cut too")
	}
	_ = os.Remove(r.timed.path) // as if the agent were gone: only the kernel is left
	for !reachable(target) {
		if time.Since(began) > 90*time.Second {
			t.Fatal("the kernel did not end the block")
		}
		time.Sleep(time.Second)
	}
	t.Logf("blocked for %.0f s of the 60 asked, ended by the kernel alone", time.Since(began).Seconds())
	if ok, out := r.lift("ip_block", "9.9.9.9", "lifted"); !ok {
		t.Fatal(out)
	}
	if after, _ := execNft("", "-s", "list", "ruleset"); strings.TrimSpace(after) != strings.TrimSpace(before) {
		t.Fatalf("the firewall is not as before:\n%s", after)
	}
}

func TestRealPauseFreezesALoginSession(t *testing.T) {
	r := labResponder(t)
	if no := r.cannot(); no != "" {
		t.Errorf("a host that can do both says it cannot: %s", no)
	}
	tick := filepath.Join(t.TempDir(), "tick")
	// Writing loginuid is what a login program does: the kernel then gives the process a session.
	login := exec.Command("sh", "-c", "echo 1001 > /proc/self/loginuid && cat /proc/self/sessionid && while :; do date +%s >> "+tick+"; sleep 0.1; done")
	out, _ := login.StdoutPipe()
	if err := login.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = login.Process.Kill(); _ = login.Wait() }()
	buf := make([]byte, 32)
	n, _ := out.Read(buf)
	session, err := strconv.ParseUint(strings.TrimSpace(string(buf[:n])), 10, 64)
	if err != nil || session == noSession {
		t.Skipf("this container cannot open a login session (%q): run on the lab host", buf[:n])
	}
	size := func() int64 {
		if st, err := os.Stat(tick); err == nil {
			return st.Size()
		}
		return 0
	}
	time.Sleep(time.Second)
	if size() == 0 {
		t.Fatal("control: the session is not running")
	}
	ok, why := r.pause(map[string]any{"session": float64(session), "minutes": float64(1)}, "2")
	if !ok {
		t.Fatal(why)
	}
	still := size()
	time.Sleep(2 * time.Second)
	if size() != still {
		t.Error("the session kept running while frozen")
	}
	if ok, out := r.lift("session_pause", strconv.FormatUint(session, 10), "lifted"); !ok {
		t.Fatal(out)
	}
	time.Sleep(time.Second)
	if size() == still {
		t.Error("the session did not wake")
	}
	t.Log(why)
}
