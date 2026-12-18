package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"testing"
	"time"
)

func newKey(t *testing.T) (string, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pub), priv
}

func pubOf(priv ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
}

// The full rollover on ONE Responder that is never rebuilt: K1 -> {K1,K2} -> K2.
func TestKeyRolloverNeedsNoAgentRestart(t *testing.T) {
	h := newHarness(t)
	r := h.r
	k1 := h.priv
	k2pub, k2 := newKey(t)

	h.r.handle(h.cmd(1, func(p *commandPayload) { p.ActionType, p.Params = "key_trust", map[string]any{"pubkey": k2pub} }))
	expect(t, h.last(), "completed", "2 key(s) trusted")

	h.priv = k2 // the server switches its signing key
	h.plant()
	h.r.handle(h.cmd(2, nil))
	expect(t, h.last(), "completed", "quarantined")

	h.r.handle(h.cmd(3, func(p *commandPayload) { p.ActionType, p.Params = "key_retire", map[string]any{"pubkey": pubOf(k1)} }))
	expect(t, h.last(), "completed", "1 key(s) trusted")

	h.priv = k1 // a stolen old key is now useless, though still in the file
	h.plant()
	h.r.handle(h.cmd(4, nil))
	expect(t, h.last(), "verify_failed", "any trusted server key")
	if r != h.r {
		t.Fatal("the responder was rebuilt; the point is that it was not")
	}

	h.restart() // and the retirement survives a restart
	h.r.handle(h.cmd(5, nil))
	expect(t, h.last(), "verify_failed", "any trusted server key")
	h.priv = k2
	h.r.handle(h.cmd(6, nil))
	expect(t, h.last(), "completed", "quarantined")
	h.r.handle(h.cmd(7, func(p *commandPayload) { p.ActionType, p.Params = "key_trust", map[string]any{"pubkey": pubOf(k1)} }))
	expect(t, h.last(), "failed", "never trusted again")
}

func TestAKeyCannotRetireItself(t *testing.T) {
	h := newHarness(t)
	h.r.handle(h.cmd(1, func(p *commandPayload) {
		p.ActionType, p.Params = "key_retire", map[string]any{"pubkey": pubOf(h.priv)}
	}))
	expect(t, h.last(), "failed", "cannot retire itself")
	other, _ := newKey(t)
	h.r.handle(h.cmd(2, func(p *commandPayload) { p.ActionType, p.Params = "key_trust", map[string]any{"pubkey": "short"} }))
	expect(t, h.last(), "failed", "not a base64 Ed25519")
	// Retiring a key not (yet) trusted is allowed: it blocks a known-leaked key in advance.
	h.r.handle(h.cmd(3, func(p *commandPayload) { p.ActionType, p.Params = "key_retire", map[string]any{"pubkey": other} }))
	expect(t, h.last(), "completed", "1 key(s) trusted")
	h.r.handle(h.cmd(4, func(p *commandPayload) { p.ActionType, p.Params = "key_trust", map[string]any{"pubkey": other} }))
	expect(t, h.last(), "failed", "never trusted again")
}

func TestAnUntrustedKeyCannotAddItself(t *testing.T) {
	h := newHarness(t)
	evilPub, evil := newKey(t)
	h.priv = evil
	h.r.handle(h.cmd(1, func(p *commandPayload) { p.ActionType, p.Params = "key_trust", map[string]any{"pubkey": evilPub} }))
	expect(t, h.last(), "verify_failed", "any trusted server key")
}

func TestKeyFileIsHotReloaded(t *testing.T) {
	h := newHarness(t)
	k2pub, k2 := newKey(t)
	f := h.cfg.ServerPubKey
	old, _ := os.ReadFile(f)
	if err := os.WriteFile(f, append(append(old, '\n'), []byte("# next key\n"+k2pub+"\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Minute)
	_ = os.Chtimes(f, later, later)
	h.priv = k2
	h.r.handle(h.cmd(1, nil))
	expect(t, h.last(), "completed", "quarantined")
	if len(h.r.keys.trusted()) != 2 {
		t.Fatalf("want 2 trusted keys, got %v", h.r.keys.trusted())
	}
	// A broken edit keeps the previous keys rather than cutting the channel.
	_ = os.WriteFile(f, []byte("not a key\n"), 0o600)
	_ = os.Chtimes(f, later.Add(time.Minute), later.Add(time.Minute))
	h.plant()
	h.r.handle(h.cmd(2, nil))
	expect(t, h.last(), "completed", "quarantined")
}

func TestCorruptKeyStateFailsClosed(t *testing.T) {
	h := newHarness(t)
	_ = os.MkdirAll(h.cfg.StateDir, 0o700)
	if err := os.WriteFile(h.cfg.StateDir+"/command_keys.json", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKeySet(h.cfg.ServerPubKey, h.cfg.StateDir, nil); err == nil {
		t.Fatal("a corrupt key state must refuse to start the responder")
	}
}

// FR-SEC-07 (c): why a COMPROMISED command key needs out-of-band re-enrolment
// (agent/packaging/rekey-agent.sh), not the in-band rollover above.
func TestAStolenKeySurvivesInBandRolloverButNotTheRekey(t *testing.T) {
	h := newHarness(t)
	k1 := h.priv
	k3pub, k3 := newKey(t) // the attacker's own key
	k2pub, k2 := newKey(t) // the defenders' new key

	// The attacker, holding K1, quietly adds K3.
	h.r.handle(h.cmd(1, func(p *commandPayload) { p.ActionType, p.Params = "key_trust", map[string]any{"pubkey": k3pub} }))
	expect(t, h.last(), "completed", "2 key(s) trusted")
	// The defenders run the normal rollover: trust K2, switch, retire K1.
	h.r.handle(h.cmd(2, func(p *commandPayload) { p.ActionType, p.Params = "key_trust", map[string]any{"pubkey": k2pub} }))
	h.priv = k2
	h.r.handle(h.cmd(3, func(p *commandPayload) { p.ActionType, p.Params = "key_retire", map[string]any{"pubkey": pubOf(k1)} }))
	expect(t, h.last(), "completed", "retired key")
	// K3 was never seen by the defenders, so it still commands the agent.
	h.priv = k3
	h.plant()
	h.r.handle(h.cmd(4, nil))
	expect(t, h.last(), "completed", "quarantined")

	// Out-of-band re-key: exactly the files rekey-agent.sh writes, then the agent restarts.
	if err := os.WriteFile(h.cfg.ServerPubKey, []byte("# pinned by rekey-agent.sh\n"+k2pub+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	state := `{"added":[],"retired":["` + pubOf(k1) + `","` + k3pub + `"]}` + "\n"
	if err := os.WriteFile(h.cfg.StateDir+"/command_keys.json", []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	h.restart()
	for i, k := range []ed25519.PrivateKey{k3, k1} {
		h.priv = k
		h.plant()
		h.r.handle(h.cmd(5+i, nil))
		expect(t, h.last(), "verify_failed", "any trusted server key")
	}
	h.priv = k2
	h.r.handle(h.cmd(7, nil))
	expect(t, h.last(), "completed", "quarantined")
	h.r.handle(h.cmd(8, func(p *commandPayload) { p.ActionType, p.Params = "key_trust", map[string]any{"pubkey": k3pub} }))
	expect(t, h.last(), "failed", "never trusted again")
}
