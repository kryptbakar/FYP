//go:build accountlab

package main

// Real accounts, the real usermod and a real sshd (FR-RSP-08 a3), run as root by
// scripts/lab/account-lab.sh inside a throwaway Debian container. sshd runs with UsePAM yes,
// the Debian default. LAB_SSH_KEY is a private key authorised for the user "mallory".

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func keyLogin(user string) bool {
	out, err := exec.Command("ssh", "-i", os.Getenv("LAB_SSH_KEY"), "-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5",
		user+"@127.0.0.1", "echo in").Output()
	return err == nil && strings.TrimSpace(string(out)) == "in"
}

func TestRealAccountDisableAndEnable(t *testing.T) {
	r := &Responder{cfg: Config{StateDir: t.TempDir()}}
	a := r.newAccounts()
	act := func(kind, user string) string {
		t.Helper()
		ok, out := r.execute(commandPayload{ActionType: kind, Params: map[string]any{"user": user}})
		if !ok {
			t.Fatalf("%s %s: %s", kind, user, out)
		}
		return out
	}
	if !keyLogin("mallory") {
		t.Fatal("control: the key login must work before disabling")
	}
	// Control: what the agent did before (password lock only) does not stop a key login.
	if ok, out := runCmd("usermod", "-L", "mallory"); !ok {
		t.Fatal(out)
	}
	t.Logf("password lock only (old behaviour): key login works = %v", keyLogin("mallory"))
	if ok, out := runCmd("usermod", "-U", "mallory"); !ok {
		t.Fatal(out)
	}
	for _, user := range []string{"mallory", "waslocked", "hasexpiry"} {
		before, _, err := a.entry(user)
		if err != nil {
			t.Fatal(err)
		}
		t.Log(act("user_disable", user))
		if keyLogin(user) {
			t.Errorf("%s: key login still works while disabled", user)
		}
		t.Log(act("user_enable", user))
		after, _, _ := a.entry(user)
		if before != after {
			t.Errorf("%s: shadow entry differs after enabling", user)
		} else {
			t.Logf("%s: shadow entry identical to before", user)
		}
	}
	if !keyLogin("mallory") {
		t.Error("mallory cannot log in after user_enable")
	}
}
