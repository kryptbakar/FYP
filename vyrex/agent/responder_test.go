package main

// Tests for the signed command channel's replay protection (review fix D1.3).
//
// Each test drives the real Responder.handle() with commands signed by a test
// key, executes a REAL but harmless containment action (file_quarantine of a temp
// file), and captures the result the agent reports to a fake API. "Executed" is
// therefore observed on disk, not inferred from a return value.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type report struct {
	ActionID string
	Status   string
	Output   string
}

type harness struct {
	t       *testing.T
	priv    ed25519.PrivateKey
	cfg     Config
	r       *Responder
	mu      sync.Mutex
	reports []report
	target  string // the file a command quarantines
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "server.pub.b64")
	if err := os.WriteFile(pubPath, []byte(base64.StdEncoding.EncodeToString(pub)), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, priv: priv}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(req.Body).Decode(&body)
		id := strings.TrimSuffix(strings.TrimPrefix(req.URL.Path, "/v1/commands/"), "/result")
		h.mu.Lock()
		h.reports = append(h.reports, report{ActionID: id, Status: body["status"], Output: body["output"]})
		h.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(api.Close)
	h.cfg = Config{
		AgentID:       "agent-001",
		APIURL:        api.URL,
		ServerPubKey:  pubPath,
		QuarantineDir: filepath.Join(dir, "quarantine"),
		CommandTTL:    15 * time.Minute,
		CommandSkew:   2 * time.Minute,
		StateDir:      filepath.Join(dir, "state"),
	}
	h.target = filepath.Join(dir, "malware.bin")
	h.restart()
	h.plant()
	return h
}

// restart builds a fresh Responder over the same state dir — what an agent restart does.
func (h *harness) restart() {
	h.t.Helper()
	r, err := newResponder(h.cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		h.t.Fatalf("newResponder: %v", err)
	}
	h.r = r
}

func (h *harness) plant() {
	h.t.Helper()
	if err := os.WriteFile(h.target, []byte("payload"), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) targetExists() bool {
	_, err := os.Stat(h.target)
	return err == nil
}

// cmd signs a quarantine command; mutate adjusts the payload before signing.
func (h *harness) cmd(id int, mutate func(p *commandPayload)) command {
	p := commandPayload{
		ActionID: id, AgentID: "agent-001", ActionType: "file_quarantine",
		Params:   map[string]any{"path": h.target},
		Nonce:    fmt.Sprintf("nonce-%d", id),
		IssuedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if mutate != nil {
		mutate(&p)
	}
	raw, _ := json.Marshal(p)
	return command{ID: id, SignedPayload: string(raw),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(h.priv, raw))}
}

func (h *harness) last() report {
	h.t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.reports) == 0 {
		h.t.Fatal("agent reported nothing")
	}
	return h.reports[len(h.reports)-1]
}

func expect(t *testing.T, got report, status, contains string) {
	t.Helper()
	if got.Status != status || !strings.Contains(got.Output, contains) {
		t.Fatalf("got status=%q output=%q; want status=%q containing %q", got.Status, got.Output, status, contains)
	}
}

// ----------------------------------------------------------------------------

func TestFreshSignedCommandExecutes(t *testing.T) {
	h := newHarness(t)
	h.r.handle(h.cmd(1, nil))
	expect(t, h.last(), "completed", "quarantined")
	if h.targetExists() {
		t.Fatal("file should have been quarantined")
	}
}

func TestReplayedCommandIsRefusedAndNotExecuted(t *testing.T) {
	h := newHarness(t)
	c := h.cmd(2, nil)
	h.r.handle(c)
	expect(t, h.last(), "completed", "quarantined")

	h.plant() // the "same" file is back: a replay that executed would move it again
	h.r.handle(c)
	expect(t, h.last(), "verify_failed", "replayed")
	if !h.targetExists() {
		t.Fatal("replayed command was executed")
	}
}

func TestReplayIsRefusedAcrossAgentRestart(t *testing.T) {
	h := newHarness(t)
	c := h.cmd(3, nil)
	h.r.handle(c)
	h.plant()
	h.restart() // the nonce must survive on disk
	h.r.handle(c)
	expect(t, h.last(), "verify_failed", "replayed")
	if !h.targetExists() {
		t.Fatal("command replayed after restart was executed")
	}
}

func TestExpiredCommandIsRefused(t *testing.T) {
	h := newHarness(t)
	h.r.handle(h.cmd(4, func(p *commandPayload) {
		p.IssuedAt = time.Now().Add(-16 * time.Minute).UTC().Format(time.RFC3339Nano)
	}))
	expect(t, h.last(), "verify_failed", "expired")
	if !h.targetExists() {
		t.Fatal("expired command was executed")
	}
}

func TestFutureDatedCommandIsRefused(t *testing.T) {
	h := newHarness(t)
	h.r.handle(h.cmd(5, func(p *commandPayload) {
		p.IssuedAt = time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339Nano)
	}))
	expect(t, h.last(), "verify_failed", "future")
	if !h.targetExists() {
		t.Fatal("future-dated command was executed")
	}
}

func TestSmallClockSkewIsTolerated(t *testing.T) {
	h := newHarness(t)
	h.r.handle(h.cmd(6, func(p *commandPayload) {
		p.IssuedAt = time.Now().Add(60 * time.Second).UTC().Format(time.RFC3339Nano)
	}))
	expect(t, h.last(), "completed", "quarantined")
}

func TestPythonIsoformatTimestampIsAccepted(t *testing.T) {
	// The API signs datetime.now(timezone.utc).isoformat(): microseconds and "+00:00".
	h := newHarness(t)
	h.r.handle(h.cmd(7, func(p *commandPayload) {
		p.IssuedAt = time.Now().UTC().Format("2006-01-02T15:04:05.000000") + "+00:00"
	}))
	expect(t, h.last(), "completed", "quarantined")
}

func TestEnvelopeIDMismatchIsRefusedAndReportedAgainstSignedID(t *testing.T) {
	h := newHarness(t)
	c := h.cmd(8, nil)
	c.ID = 99 // the unsigned envelope id was swapped in transit
	h.r.handle(c)
	got := h.last()
	expect(t, got, "verify_failed", "does not match signed action_id")
	if got.ActionID != "8" {
		t.Fatalf("result reported against envelope id %s; must use the signed id 8", got.ActionID)
	}
	if !h.targetExists() {
		t.Fatal("command with a mismatched envelope id was executed")
	}
}

func TestTamperedPayloadIsRefused(t *testing.T) {
	h := newHarness(t)
	c := h.cmd(9, nil)
	c.SignedPayload = strings.Replace(c.SignedPayload, "malware.bin", "etc-passwd", 1)
	h.r.handle(c)
	expect(t, h.last(), "verify_failed", "signature")
}

func TestCommandWithoutNonceIsRefused(t *testing.T) {
	h := newHarness(t)
	h.r.handle(h.cmd(10, func(p *commandPayload) { p.Nonce = "" }))
	expect(t, h.last(), "verify_failed", "no nonce")
	if !h.targetExists() {
		t.Fatal("nonce-less command was executed")
	}
}

func TestCorruptNonceStoreFailsClosed(t *testing.T) {
	h := newHarness(t)
	if err := os.WriteFile(filepath.Join(h.cfg.StateDir, "seen-command-nonces.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newResponder(h.cfg, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("a corrupt replay store must disable the command channel, not silently reset it")
	}
}

func TestOldNoncesArePrunedButRecentOnesKept(t *testing.T) {
	s, err := loadNonceStore(t.TempDir(), 17*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if ok, _ := s.claim("old", now.Add(-time.Hour), now.Add(-time.Hour)); !ok {
		t.Fatal("first claim should succeed")
	}
	if ok, _ := s.claim("recent", now.Add(-time.Minute), now); !ok {
		t.Fatal("second claim should succeed")
	}
	if _, kept := s.seen["old"]; kept {
		t.Fatal("a nonce older than the freshness window should be pruned")
	}
	if ok, _ := s.claim("recent", now, now); ok {
		t.Fatal("a nonce inside the window must still be refused")
	}
}

func TestNetworkIsolateRefusesInsteadOfFakingSuccess(t *testing.T) {
	h := newHarness(t)
	if _, err := execNft("", "--version"); err == nil {
		t.Skip("this host has nft; the no-nft refusal is covered by isolate_test.go")
	}
	ok, out := h.r.execute(commandPayload{ActionType: "network_isolate"})
	if ok || !strings.Contains(out, "needs nftables") {
		t.Fatalf("without nft, network_isolate must refuse honestly; got ok=%v out=%q", ok, out)
	}
}

// service_restart (A1) restarts only allow-listed unit names; anything else is refused
// before any command runs.
func TestServiceRestartRefusesNamesOffTheAllowList(t *testing.T) {
	r := &Responder{cfg: Config{RestartAllowed: []string{"nginx"}}}
	for _, bad := range []string{"", "-h", "nginx; reboot", "../../bin/sh", "a b", "sshd"} {
		ok, msg := r.restartService(map[string]any{"service": bad})
		if ok {
			t.Fatalf("%q must be refused, got ok (%s)", bad, msg)
		}
	}
	if ok, msg := r.execute(commandPayload{ActionType: "service_restart", Params: map[string]any{"service": "postgresql"}}); ok ||
		!strings.Contains(msg, "allow-list") {
		t.Fatalf("postgresql is not on the list: %v %s", ok, msg)
	}
}

// ---------------------------------------------------------------- clock skew (NFR-SEC-05)

func TestPollSendsTheAgentClock(t *testing.T) {
	var got string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		got = req.Header.Get(AgentTimeHeader)
		_, _ = w.Write([]byte("[]"))
	}))
	defer api.Close()
	h := newHarness(t)
	h.r.cfg.APIURL = api.URL
	fixed := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	h.r.now = func() time.Time { return fixed }
	h.r.poll(context.Background())
	if parsed, err := time.Parse(time.RFC3339Nano, got); err != nil || !parsed.Equal(fixed) {
		t.Fatalf("poll sent %s=%q; want %s", AgentTimeHeader, got, fixed.Format(time.RFC3339Nano))
	}
}

func TestSkewIsMeasuredAgainstTheServerDateHeader(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	skew, ok := skewFromDate(now.Add(-90*time.Second).Format(http.TimeFormat), now)
	if !ok || skew != 90*time.Second {
		t.Fatalf("skew=%v ok=%v; want 90s", skew, ok)
	}
	if _, ok := skewFromDate("not a date", now); ok {
		t.Fatal("an unparseable Date header must not produce a skew")
	}
}

func TestAgentWarnsOnceWhenItsClockIsOff(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_, _ = w.Write([]byte("[]"))
	}))
	defer api.Close()
	h := newHarness(t)
	h.r.cfg.APIURL = api.URL
	h.r.now = func() time.Time { return time.Now().Add(5 * time.Minute) } // agent clock 5 min fast
	h.r.poll(context.Background())
	if !h.r.skewWarned {
		t.Fatal("a 5-minute skew must be flagged by the agent")
	}
	h.r.now = time.Now
	h.r.poll(context.Background())
	if h.r.skewWarned {
		t.Fatal("the warning must clear once the clock is back within tolerance")
	}
}
