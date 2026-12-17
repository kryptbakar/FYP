package main

// FR-SEC-07 (a): command-signing key rollover with no agent restart.
//
// The agent trusts a SET of Ed25519 keys, not one:
//   * the keys in SERVER_PUBKEY (one base64 key per line; '#' comments). The file is re-read
//     whenever it changes, so an operator can add or remove a key on a host without restarting;
//   * keys added in-band by a `key_trust` command, which must itself be signed by a key the
//     agent already trusts (and, server-side, approved by two people).
// A `key_retire` command removes a key PERMANENTLY: a retired key is not trusted again even if
// it is still in the file, so a stolen old key stays dead after the rollover. A key cannot
// retire the key that signed the retirement (sign it with the new key), and the last trusted
// key cannot be retired (that would cut the command channel for good).
//
// Rollover, as the server runs it (docs/THREAT-MODEL.md "Key lifecycle"):
//   1. key_trust(K2) signed by K1, to every agent   -> agents trust {K1, K2}
//   2. the server switches its signing key to K2     -> commands verify under K2
//   3. key_retire(K1) signed by K2, to every agent  -> agents trust {K2}
// State (added + retired keys) is persisted under AGENT_STATE_DIR, written atomically.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type keyState struct {
	Added   []string `json:"added"`
	Retired []string `json:"retired"`
}

type keySet struct {
	file, statePath string
	log             *slog.Logger

	mu       sync.Mutex
	fileMod  time.Time
	fileSize int64
	fileKeys []string // base64
	added    map[string]bool
	retired  map[string]bool
}

func decodeKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("not a base64 Ed25519 public key (len=%d)", len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

func parseKeyFile(raw []byte) ([]string, error) {
	var keys []string
	for _, line := range bytes.Split(raw, []byte("\n")) {
		s := strings.TrimSpace(string(line))
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if _, err := decodeKey(s); err != nil {
			return nil, err
		}
		keys = append(keys, s)
	}
	if len(keys) == 0 {
		return nil, errors.New("no key in the file")
	}
	return keys, nil
}

func loadKeySet(file, stateDir string, log *slog.Logger) (*keySet, error) {
	k := &keySet{file: file, statePath: filepath.Join(stateDir, "command_keys.json"), log: log,
		added: map[string]bool{}, retired: map[string]bool{}}
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("read server pubkey: %w", err)
	}
	if k.fileKeys, err = parseKeyFile(raw); err != nil {
		return nil, fmt.Errorf("bad server pubkey file: %w", err)
	}
	if st, err := os.Stat(file); err == nil {
		k.fileMod, k.fileSize = st.ModTime(), st.Size()
	}
	if b, err := os.ReadFile(k.statePath); err == nil {
		var s keyState
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, fmt.Errorf("corrupt key state %s: %w", k.statePath, err) // fail closed
		}
		for _, x := range s.Added {
			k.added[x] = true
		}
		for _, x := range s.Retired {
			k.retired[x] = true
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return k, nil
}

// reload re-reads the key file if it changed. A broken file keeps the previous keys.
func (k *keySet) reload() {
	st, err := os.Stat(k.file)
	if err != nil || (st.ModTime().Equal(k.fileMod) && st.Size() == k.fileSize) {
		return
	}
	raw, err := os.ReadFile(k.file)
	if err == nil {
		var keys []string
		if keys, err = parseKeyFile(raw); err == nil {
			k.fileKeys, k.fileMod, k.fileSize = keys, st.ModTime(), st.Size()
			k.log.Info("command keys reloaded from file", "keys", len(keys))
			return
		}
	}
	k.log.Error("command key file changed but is unusable; keeping the previous keys", "err", err)
	k.fileMod, k.fileSize = st.ModTime(), st.Size() // do not re-log every poll
}

func (k *keySet) trustedLocked() []string {
	seen, out := map[string]bool{}, []string{}
	for _, s := range append(append([]string{}, k.fileKeys...), keysOf(k.added)...) {
		if !k.retired[s] && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func keysOf(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// verify returns the base64 key that verified the signature, if any trusted key did.
func (k *keySet) verify(msg, sig []byte) (string, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.reload()
	for _, s := range k.trustedLocked() {
		if pub, err := decodeKey(s); err == nil && ed25519.Verify(pub, msg, sig) {
			return s, true
		}
	}
	return "", false
}

func (k *keySet) trusted() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.trustedLocked()
}

func (k *keySet) persistLocked() error {
	b, _ := json.Marshal(keyState{Added: keysOf(k.added), Retired: keysOf(k.retired)})
	if err := os.MkdirAll(filepath.Dir(k.statePath), 0o700); err != nil {
		return err
	}
	tmp := k.statePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, k.statePath)
}

func (k *keySet) trust(b64, signer string) (bool, string) {
	if _, err := decodeKey(b64); err != nil {
		return false, "key_trust: " + err.Error()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.retired[b64] {
		return false, "key_trust refused: that key was retired and is never trusted again"
	}
	k.added[b64] = true
	if err := k.persistLocked(); err != nil {
		delete(k.added, b64)
		return false, "key_trust: cannot persist: " + err.Error()
	}
	return true, fmt.Sprintf("trusted key %s… (signed by %s…); %d key(s) trusted", b64[:8], signer[:8], len(k.trustedLocked()))
}

func (k *keySet) retire(b64, signer string) (bool, string) {
	if _, err := decodeKey(b64); err != nil {
		return false, "key_retire: " + err.Error()
	}
	if b64 == signer {
		return false, "key_retire refused: a key cannot retire itself; sign the retirement with the new key"
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	left := 0
	for _, s := range k.trustedLocked() {
		if s != b64 {
			left++
		}
	}
	if left == 0 {
		return false, "key_retire refused: it would leave no trusted key"
	}
	k.retired[b64] = true
	delete(k.added, b64)
	if err := k.persistLocked(); err != nil {
		delete(k.retired, b64)
		return false, "key_retire: cannot persist: " + err.Error()
	}
	return true, fmt.Sprintf("retired key %s… permanently; %d key(s) trusted", b64[:8], left)
}
