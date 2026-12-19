package main

// user_disable and user_enable (FR-RSP-01, FR-RSP-08).
//
// Locking the password (`usermod -L`) is not enough to contain an account: on a host where
// sshd uses PAM (the Debian and Ubuntu default) a locked password does not stop a login with
// an SSH key. So disabling also EXPIRES the account (`usermod -e 1`), which the PAM account
// phase and sshd both check, whatever the authentication method.
//
// Enabling must return the account to the state it was in, not to "unlocked": an account that
// was already locked, or already had an expiry date, must get exactly that back. The earlier
// state is recorded before anything changes, and the shadow entry is compared after the
// reversal. The record holds a SHA-256 of the entry, never the password hash itself.
//
// Neither action ends sessions that are already open; the output says so, and process_kill is
// the action for that.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// userName is the shape useradd accepts. It also keeps a value such as "-R" from reaching
// usermod as an option.
var userName = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

type accountRecord struct {
	User        string `json:"user"`
	Locked      bool   `json:"locked"`       // the password was already locked
	Expire      string `json:"expire"`       // days since the epoch, "" = never
	EntrySHA256 string `json:"entry_sha256"` // of the whole shadow entry
}

// accounts holds what the two actions touch, so tests can replace it.
type accounts struct {
	shadow   string
	stateDir string
	usermod  func(args ...string) (bool, string)
}

func (r *Responder) newAccounts() *accounts {
	return &accounts{shadow: "/etc/shadow", stateDir: r.cfg.StateDir,
		usermod: func(args ...string) (bool, string) { return runCmd("usermod", args...) }}
}

// entry returns the user's shadow line, split into fields.
func (a *accounts) entry(user string) (string, []string, error) {
	raw, err := os.ReadFile(a.shadow)
	if err != nil {
		return "", nil, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(line, ":")
		if f[0] == user && len(f) >= 8 {
			return line, f, nil
		}
	}
	return "", nil, fmt.Errorf("no local account %q on this host", user)
}

func entryDigest(line string) string {
	h := sha256.Sum256([]byte(line))
	return hex.EncodeToString(h[:])
}

func (a *accounts) recordPath(user string) string {
	return filepath.Join(a.stateDir, "account-"+user+".json")
}

func accountParam(params map[string]any) (string, string) {
	u, _ := params["user"].(string)
	if u == "" {
		return "", "missing 'user' param"
	}
	if !userName.MatchString(u) {
		return "", "invalid 'user' param"
	}
	return u, ""
}

// Disable locks the password and expires the account, and reports success only when both are
// visible in the shadow entry.
func (a *accounts) Disable(params map[string]any) (bool, string) {
	user, why := accountParam(params)
	if why != "" {
		return false, why
	}
	line, f, err := a.entry(user)
	if err != nil {
		return false, "cannot disable: " + err.Error()
	}
	// Keep the FIRST record: disabling twice must not overwrite the original state with the
	// disabled one, or enabling would restore "disabled".
	if _, err := os.Stat(a.recordPath(user)); errors.Is(err, os.ErrNotExist) {
		b, _ := json.Marshal(accountRecord{User: user, Locked: strings.HasPrefix(f[1], "!"),
			Expire: f[7], EntrySHA256: entryDigest(line)})
		if err := os.MkdirAll(a.stateDir, 0o700); err != nil {
			return false, "state dir: " + err.Error()
		}
		if err := os.WriteFile(a.recordPath(user), b, 0o600); err != nil {
			return false, "could not record the account's earlier state (needed to reverse this): " + err.Error()
		}
	}
	if ok, out := a.usermod("-L", "-e", "1", user); !ok {
		return false, out
	}
	_, f, err = a.entry(user)
	if err != nil || !strings.HasPrefix(f[1], "!") || f[7] != "1" {
		return false, "usermod reported success but the account is not locked and expired: NOT disabled"
	}
	return true, fmt.Sprintf("disabled %s: password locked and account expired (password, key and cron logins refused); "+
		"sessions already open are not ended, use process_kill", user)
}

// Enable puts back the lock and expiry the account had before Disable.
func (a *accounts) Enable(params map[string]any) (bool, string) {
	user, why := accountParam(params)
	if why != "" {
		return false, why
	}
	b, err := os.ReadFile(a.recordPath(user))
	if err != nil {
		return false, "no record of disabling " + user + " on this host: refusing to guess its earlier state"
	}
	var rec accountRecord
	if err := json.Unmarshal(b, &rec); err != nil || rec.User != user {
		return false, "the record of disabling " + user + " is unreadable: refusing to guess its earlier state"
	}
	expire := ""
	if rec.Expire != "" {
		days, err := strconv.ParseInt(rec.Expire, 10, 64)
		if err != nil {
			return false, "recorded expiry is not a number: " + rec.Expire
		}
		expire = time.Unix(days*86400, 0).UTC().Format("2006-01-02")
	}
	args := []string{"-e", expire}
	if !rec.Locked {
		args = append(args, "-U")
	}
	if ok, out := a.usermod(append(args, user)...); !ok {
		return false, out
	}
	line, f, err := a.entry(user)
	if err != nil {
		return false, "cannot verify: " + err.Error()
	}
	if strings.HasPrefix(f[1], "!") != rec.Locked || f[7] != rec.Expire {
		return false, "usermod reported success but the lock or expiry differs from before: NOT restored"
	}
	_ = os.Remove(a.recordPath(user))
	if entryDigest(line) != rec.EntrySHA256 {
		return true, "enabled " + user + ": lock and expiry restored; another field changed while it was disabled (for example a new password)"
	}
	return true, "enabled " + user + ": account entry restored exactly"
}
