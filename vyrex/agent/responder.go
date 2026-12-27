package main

// Active-response responder — the agent end of the SIGNED command channel.
//
// The agent polls the server for approved commands, verifies each command's
// Ed25519 signature against the server public key it was provisioned with
// (NOT a key supplied by the command), and only then executes a containment
// action. An unsigned/forged/tampered command is refused and reported. Actions
// are containment-only (kill / isolate / quarantine / disable) — never patching.
//
// Replay protection (review fix D1.3). A valid signature proves WHO issued a
// command, not that it is NEW: an attacker who captured one genuine signed
// command could replay it to re-run a kill or quarantine forever. So, after the
// signature, every command must also:
//   1. carry an envelope id equal to the SIGNED action_id (the envelope id is not
//      covered by the signature, so it is never trusted on its own);
//   2. be fresh: issued within CommandTTL, and no more than CommandSkew ahead;
//   3. carry a nonce the agent has never accepted before. Accepted nonces are
//      persisted to disk BEFORE execution, so neither a replay nor a crash between
//      "accepted" and "executed" can make the same command run twice, even after
//      a restart. Nonces older than the freshness window are pruned: a command
//      that old is already refused by check 2.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type command struct {
	ID            int    `json:"id"`
	SignedPayload string `json:"signed_payload"`
	Signature     string `json:"signature"`
	SigningPubkey string `json:"signing_pubkey"`
}

type commandPayload struct {
	ActionID   int            `json:"action_id"`
	AgentID    string         `json:"agent_id"`
	ActionType string         `json:"action_type"`
	Params     map[string]any `json:"params"`
	Nonce      string         `json:"nonce"`
	IssuedAt   string         `json:"issued_at"`
}

type Responder struct {
	cfg    Config
	keys   *keySet // FR-SEC-07 (a): every key it trusts; rollover needs no restart (keyset.go)
	client *http.Client
	log    *slog.Logger
	nonces *nonceStore
	now    func() time.Time // injectable clock, so freshness is testable

	skewWarned bool // already warned about this clock skew (log once per episode)
	refused    refusals
	look       func(string) (string, error) // exec.LookPath, replaceable in tests

	timed   *timedStore // blocks and pauses in force, and when each ends (timed.go)
	blocker *blocker
	freezer *freezer
	outbox  *outbox   // what the server has not been told yet
	reflex  *reflexes // standing orders (reflex.go)
	mender  *mender   // known-good copies of configuration files (mend.go); nil when not used
	decoys  *decoySet
	sensing bool         // the kernel sensor is on, so a standing order can see its trigger
	emit    func(Sample) // sends one event down the ordinary telemetry path (fire drill)

	cannotText string // timed actions this host could not carry out (timed.go), and when that was looked up
	cannotAt   time.Time
}

func newResponder(cfg Config, log *slog.Logger) (*Responder, error) {
	keys, err := loadKeySet(cfg.ServerPubKey, cfg.StateDir, log)
	if err != nil {
		return nil, err
	}
	// No replay state, no responder: running without it would silently drop the
	// protection, so a missing or corrupt store disables the command channel instead.
	nonces, err := loadNonceStore(cfg.StateDir, cfg.CommandTTL+cfg.CommandSkew)
	if err != nil {
		return nil, fmt.Errorf("replay-protection state: %w", err)
	}
	// The same rule for actions that end by themselves: without the record of what is in force,
	// a frozen session could stay frozen.
	timed, err := loadTimed(cfg.StateDir)
	if err != nil {
		return nil, fmt.Errorf("record of timed actions: %w", err)
	}
	r := &Responder{
		cfg: cfg, keys: keys,
		client: apiClient(cfg, 15*time.Second), log: log,
		nonces: nonces, now: time.Now, look: exec.LookPath,
		timed: timed, outbox: loadOutbox(cfg.StateDir, log),
	}
	r.blocker, r.freezer = r.newBlocker(), r.newFreezer()
	r.loadOrders()
	if len(cfg.MendPaths) > 0 {
		if r.mender, err = openMender(cfg.MendPaths, cfg.StateDir); err != nil {
			log.Error("no known-good copies: file_rollback is off", "err", err)
			r.mender = nil
		}
	}
	return r, nil
}

// nonceStore is the persisted set of command nonces this agent has accepted.
type nonceStore struct {
	path   string
	window time.Duration // how long a nonce must be remembered (TTL + skew)
	mu     sync.Mutex
	seen   map[string]time.Time // nonce -> signed issued_at
}

func loadNonceStore(dir string, window time.Duration) (*nonceStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &nonceStore{path: filepath.Join(dir, "seen-command-nonces.json"),
		window: window, seen: map[string]time.Time{}}
	raw, err := os.ReadFile(s.path)
	switch {
	case err == nil:
		if jerr := json.Unmarshal(raw, &s.seen); jerr != nil {
			// Fail closed: forgetting which commands already ran is exactly a replay hole.
			return nil, fmt.Errorf("corrupt nonce store %s: %w", s.path, jerr)
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	return s, nil
}

// claim records nonce and reports whether it was new. It is flushed to disk before
// returning true, so the caller may only execute once the claim is durable.
func (s *nonceStore) claim(nonce string, issued, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.seen[nonce]; dup {
		return false, nil
	}
	for n, t := range s.seen {
		if now.Sub(t) > s.window {
			delete(s.seen, n)
		}
	}
	s.seen[nonce] = issued
	if err := s.flush(); err != nil {
		delete(s.seen, nonce) // not durable, so not claimed: the caller must refuse to run it
		return false, err
	}
	return true, nil
}

func (s *nonceStore) flush() error {
	raw, err := json.Marshal(s.seen)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path) // atomic replace: never a half-written store
}

func (r *Responder) Run(ctx context.Context) {
	r.log.Info("responder up (signed command channel)", "api", r.cfg.APIURL, "poll", r.cfg.ResponsePoll.String(),
		"wait", r.cfg.ResponseWait.String())
	var timers sync.WaitGroup
	timers.Add(1)
	go func() { defer timers.Done(); r.watchTimed(ctx) }()
	defer timers.Wait()
	for ctx.Err() == nil {
		asked := time.Now()
		got := r.poll(ctx)
		r.flushNotes()
		// The server holds an empty poll open (RESPONSE_WAIT_SEC), so a command arrives within a
		// second of being signed. When it answers at once with nothing (an older server, an
		// error), fall back to asking every RESPONSE_POLL_SEC.
		if got > 0 || time.Since(asked) > time.Second {
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(r.cfg.ResponsePoll):
		}
	}
}

// AgentTimeHeader carries the agent's clock on every poll, so the server can flag a host
// whose clock has drifted (NFR-SEC-05): signed commands carry an issue time and are
// refused outside the freshness window, so a skewed clock silently blocks containment.
const AgentTimeHeader = "X-Agent-Time"

// AgentCannotHeader names the timed actions this host could not carry out, with the reason. Empty: none.
const AgentCannotHeader = "X-Agent-Cannot"

// AgentCertHeader says when this agent's own certificate ends. That day the server refuses the agent,
// so the SOC is told weeks before (services/api/app/selfcheck.py).
const AgentCertHeader = "X-Agent-Cert-Ends"

// certEnds reads the date from the client certificate; empty when there is none to read. The file is
// read again at every poll because a new certificate can be put in place while the agent runs.
func certEnds(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return ""
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	return c.NotAfter.UTC().Format(time.RFC3339)
}

// ClockSkewWarn is the drift beyond which the agent warns about its own clock.
const ClockSkewWarn = 60 * time.Second

// skewFromDate is (agent clock - server clock) from the server's HTTP Date header, which
// has one-second resolution; ok is false when the header is missing or unparseable.
func skewFromDate(date string, now time.Time) (time.Duration, bool) {
	if date == "" {
		return 0, false
	}
	t, err := http.ParseTime(date)
	if err != nil {
		return 0, false
	}
	return now.Sub(t), true
}

func (r *Responder) checkClock(resp *http.Response) {
	skew, ok := skewFromDate(resp.Header.Get("Date"), r.now())
	if !ok {
		return
	}
	bad := skew > ClockSkewWarn || -skew > ClockSkewWarn
	if bad && !r.skewWarned {
		r.log.Warn("CLOCK SKEW: this host's clock differs from the VYREX server's; signed commands may be refused. "+
			"Point it at the site's NTP server.", "skew", skew.Round(time.Second).String())
	} else if !bad && r.skewWarned {
		r.log.Info("clock back within tolerance of the server", "skew", skew.Round(time.Second).String())
	}
	r.skewWarned = bad
}

// poll fetches and carries out the waiting commands; it returns how many there were.
func (r *Responder) poll(ctx context.Context) int {
	url := fmt.Sprintf("%s/v1/agents/%s/commands", r.cfg.APIURL, r.cfg.AgentID)
	if r.cfg.ResponseWait > 0 {
		url += fmt.Sprintf("?wait=%d", int(r.cfg.ResponseWait.Seconds()))
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+r.cfg.APIToken)
	req.Header.Set(AgentTimeHeader, r.now().UTC().Format(time.RFC3339Nano))
	req.Header.Set(AgentCannotHeader, r.cannot())
	if ends := certEnds(r.cfg.ClientCert); ends != "" {
		req.Header.Set(AgentCertHeader, ends)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return 0 // server not reachable this tick; try again later
	}
	defer resp.Body.Close()
	r.checkClock(resp)
	if resp.StatusCode != http.StatusOK {
		r.refused.warn(r.log, "command", resp)
		return 0
	}
	var cmds []command
	if err := json.NewDecoder(resp.Body).Decode(&cmds); err != nil {
		return 0
	}
	for _, c := range cmds {
		r.handle(c)
	}
	return len(cmds)
}

func (r *Responder) handle(c command) {
	// 1) Verify the signature against OUR trusted server key (zero-trust on the channel).
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	signer, ok := "", false
	if err == nil {
		signer, ok = r.keys.verify([]byte(c.SignedPayload), sig)
	}
	if !ok {
		r.log.Warn("REFUSED command: signature verification failed", "action", c.ID)
		r.report(c.ID, "verify_failed", "Ed25519 signature did not verify against any trusted server key")
		return
	}
	var p commandPayload
	if err := json.Unmarshal([]byte(c.SignedPayload), &p); err != nil {
		r.report(c.ID, "failed", "could not parse signed payload")
		return
	}
	// 2) The envelope id is outside the signature; the signed action_id is the truth.
	//    Report against the SIGNED id, never the possibly-swapped envelope one.
	if p.ActionID != c.ID {
		r.log.Warn("REFUSED command: envelope id does not match signed action_id", "envelope", c.ID, "signed", p.ActionID)
		r.report(p.ActionID, "verify_failed", fmt.Sprintf("envelope id %d does not match signed action_id %d", c.ID, p.ActionID))
		return
	}
	if p.AgentID != r.cfg.AgentID {
		r.report(c.ID, "failed", "command addressed to a different agent")
		return
	}
	// 3) Freshness.
	issued, why := r.issuedAt(p)
	if why != "" {
		r.log.Warn("REFUSED command: not fresh", "action", c.ID, "reason", why)
		r.report(c.ID, "verify_failed", why)
		return
	}
	// 4) Replay: the nonce must be new, and the claim durable, before anything runs.
	if p.Nonce == "" {
		r.report(c.ID, "verify_failed", "signed command carries no nonce; refusing (replay protection)")
		return
	}
	first, err := r.nonces.claim(p.Nonce, issued, r.now())
	if err != nil {
		r.report(c.ID, "failed", "cannot persist replay-protection state, refusing to execute: "+err.Error())
		return
	}
	if !first {
		if r.outbox.hasResult(c.ID) {
			return // it ran; its result is still on the way
		}
		r.log.Warn("REFUSED command: replayed nonce", "action", c.ID)
		r.report(c.ID, "verify_failed", "replayed command: this nonce was already accepted")
		return
	}
	r.log.Info("executing signed command", "action", c.ID, "type", p.ActionType)
	var out string
	switch p.ActionType { // key lifecycle needs to know WHICH key signed the command
	case "key_trust", "key_retire":
		key, _ := p.Params["pubkey"].(string)
		if p.ActionType == "key_trust" {
			ok, out = r.keys.trust(key, signer)
		} else {
			ok, out = r.keys.retire(key, signer)
		}
	case "reflex_arm": // kept exactly as signed, so it can be checked again at every start
		ok, out = r.arm(c, p)
	default:
		ok, out = r.execute(p)
	}
	status := "completed"
	if !ok {
		status = "failed"
	}
	r.report(c.ID, status, out)
}

// issuedAt parses the SIGNED issued_at and checks it against the freshness window.
// Returns the time and "" when fresh, or a refusal reason.
func (r *Responder) issuedAt(p commandPayload) (time.Time, string) {
	t, err := time.Parse(time.RFC3339Nano, p.IssuedAt)
	if err != nil {
		return time.Time{}, fmt.Sprintf("unparseable issued_at %q; refusing", p.IssuedAt)
	}
	age := r.now().Sub(t)
	if age > r.cfg.CommandTTL {
		return t, fmt.Sprintf("expired command: issued %s ago, older than the %s window", age.Round(time.Second), r.cfg.CommandTTL)
	}
	if -age > r.cfg.CommandSkew {
		return t, fmt.Sprintf("command dated %s in the future, beyond the %s clock-skew allowance", (-age).Round(time.Second), r.cfg.CommandSkew)
	}
	return t, ""
}

// execute performs the containment action. Each executor attempts the real
// operation and reports what happened (including graceful failure where the lab
// container lacks privileges — honest, not silently "successful").
func (r *Responder) execute(p commandPayload) (bool, string) {
	switch p.ActionType {
	case "file_quarantine":
		return r.quarantine(p.Params)
	case "process_kill":
		return r.killProcess(p.Params)
	case "network_isolate":
		// FR-RSP-06 (isolate.go). It used to run `nft -f -` with EMPTY input, which nft
		// accepts as a no-op, and so reported "completed" while isolating nothing (review fix
		// D1.7). Now it loads a real table and verifies it is present before reporting.
		return r.newIsolator().Isolate(p.Params)
	case "network_release":
		// FR-RSP-08: the reversal. Removes only VYREX's own table and checks the host's
		// ruleset is exactly what it was before isolation.
		return r.newIsolator().Release()
	case "service_restart":
		return r.restartService(p.Params)
	case "user_disable":
		return r.newAccounts().Disable(p.Params) // account.go
	// FR-RSP-08 reversals (each requested against the original action, under the same
	// two-person rule; the server links the two in the audit chain).
	case "file_restore":
		return r.restoreFile(p.Params)
	case "user_enable":
		return r.newAccounts().Enable(p.Params) // account.go
	// Actions that end by themselves (timed.go), and ending one early.
	case "ip_block":
		return r.block(p.Params, strconv.Itoa(p.ActionID))
	case "session_pause":
		return r.pause(p.Params, strconv.Itoa(p.ActionID))
	case "ip_unblock":
		ip, why := blockAddress(p.Params)
		if why != "" {
			return false, why
		}
		return r.lift("ip_block", ip.String(), "lifted")
	case "session_resume":
		session, why := sessionParam(p.Params)
		if why != "" {
			return false, why
		}
		return r.lift("session_pause", strconv.FormatUint(session, 10), "lifted")
	case "reflex_disarm":
		return r.disarm(p.Params)
	case "file_rollback":
		return r.mender.Rollback(p.Params) // mend.go
	case "rollback_undo":
		return r.mender.Undo(p.Params)
	case "baseline_accept":
		return r.mender.Accept(p.Params)
	case "drill":
		return r.drill(p.Params)
	default:
		return false, "unknown action_type: " + p.ActionType
	}
}

// serviceName: a unit name only. The API checks the same shape; the agent re-checks it and
// also requires the name to be on its own allow-list (RESTART_ALLOWED_SERVICES), so a
// compromised server cannot restart arbitrary units. No shell is involved.
var serviceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._-]{0,63}$`)

func (r *Responder) restartService(params map[string]any) (bool, string) {
	name, _ := params["service"].(string)
	if !serviceName.MatchString(name) {
		return false, "invalid 'service' param"
	}
	allowed := false
	for _, s := range r.cfg.RestartAllowed {
		if s == name {
			allowed = true
			break
		}
	}
	if !allowed {
		return false, fmt.Sprintf("service %q is not on this agent's restart allow-list", name)
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		return runCmd("systemctl", "restart", name)
	}
	return runCmd("service", name, "restart")
}

// drill sends one marked event down the ordinary telemetry path, so the whole chain (sensor data,
// detection, decision, signed command, action) can be timed on this host. The address it names is
// from TEST-NET-1 (RFC 5737), which belongs to nobody.
func (r *Responder) drill(params map[string]any) (bool, string) {
	ip, why := blockAddress(params)
	if why != "" || !within(ip, "192.0.2.0/24") {
		return false, "a drill uses an address from 192.0.2.0/24 only"
	}
	if r.emit == nil {
		return false, "this agent cannot send a drill event"
	}
	r.emit(Sample{Kind: "audit_event", At: r.now(), Payload: map[string]any{"action": "defense_drill",
		"drill_id": params["drill_id"], "remote_ip": ip.String(), "success": true}})
	return true, "drill event sent"
}

func (r *Responder) quarantine(params map[string]any) (bool, string) {
	path, _ := params["path"].(string)
	if path == "" {
		return false, "missing 'path' param"
	}
	if err := os.MkdirAll(r.cfg.QuarantineDir, 0o700); err != nil {
		return false, "mkdir quarantine: " + err.Error()
	}
	info, err := os.Lstat(path)
	if err != nil {
		return false, fmt.Sprintf("quarantine: %v", err)
	}
	if !info.Mode().IsRegular() {
		return false, "quarantine: only regular files are quarantined (not links, devices or directories)"
	}
	sum, err := fileSHA256(path)
	if err != nil {
		return false, "quarantine: hash: " + err.Error()
	}
	// Unique name (two files called "payload" in different folders must not collide), and a
	// manifest beside it so the quarantine can be reversed exactly (FR-RSP-08).
	dst := filepath.Join(r.cfg.QuarantineDir, sum[:16]+"-"+filepath.Base(path)+".quarantined")
	if err := os.Rename(path, dst); err != nil {
		return false, fmt.Sprintf("quarantine move failed: %v", err)
	}
	_ = os.Chmod(dst, 0o000) // neutralize
	m := quarantineManifest{Original: path, Mode: uint32(info.Mode().Perm()), SHA256: sum, Stored: dst}
	if err := writeManifest(dst+".json", m); err != nil {
		return true, fmt.Sprintf("quarantined %s -> %s (mode 000), but the restore manifest could not be written: %v", path, dst, err)
	}
	return true, fmt.Sprintf("quarantined %s -> %s (mode 000, sha256 %s)", path, dst, sum[:16])
}

func (r *Responder) killProcess(params map[string]any) (bool, string) {
	pidf, ok := params["pid"].(float64)
	if !ok {
		return false, "missing/invalid 'pid' param"
	}
	pid := int(pidf)
	if pid <= 1 || pid == os.Getpid() {
		return false, fmt.Sprintf("refusing to kill pid %d", pid)
	}
	// Approval takes minutes, and a pid is reused: the program the approvers saw must still be
	// the one running under it.
	if want, _ := params["exe"].(string); want != "" {
		if now, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err != nil || strings.TrimSuffix(now, " (deleted)") != want {
			return false, fmt.Sprintf("pid %d is no longer %s: nothing was killed", pid, want)
		}
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false, "find process: " + err.Error()
	}
	if err := proc.Kill(); err != nil {
		return false, fmt.Sprintf("kill pid %d failed: %v", pid, err)
	}
	return true, "killed pid " + strconv.Itoa(pid)
}

func runCmd(name string, args ...string) (bool, string) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return false, fmt.Sprintf("%s failed: %v (%s)", name, err, string(out))
	}
	return true, fmt.Sprintf("%s ok: %s", name, string(out))
}

// report sends a result. One the server could not take is kept (outbox.go) and sent again: a result
// lost on the way would leave the server not knowing what is in force on this host.
func (r *Responder) report(actionID int, status, output string) {
	body := map[string]any{"status": status, "output": output}
	if !r.sendResult(actionID, body) {
		body["action_id"] = strconv.Itoa(actionID) // text: a large number would come back from JSON as 1e+06
		r.outbox.add("result", body)
	}
}

// sendResult reports whether the server answered; a refusal is an answer.
func (r *Responder) sendResult(actionID int, result map[string]any) bool {
	body, _ := json.Marshal(result)
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/v1/commands/%d/result", r.cfg.APIURL, actionID), bytes.NewReader(body))
	if err != nil {
		return true
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.cfg.APIToken)
	resp, err := r.client.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode < 500 && resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusTooManyRequests
}
