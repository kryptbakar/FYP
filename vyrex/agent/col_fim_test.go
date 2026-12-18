package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fimChanges(t *testing.T, c *FIMCollector) map[string]map[string]any {
	t.Helper()
	got, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, s := range got {
		if s.Kind == "fim_event" {
			out[filepath.Base(s.Payload["path"].(string))] = s.Payload
		} else {
			out["#"+s.Payload["metric"].(string)] = s.Payload
		}
	}
	return out
}

func TestFIMReportsSetuidAsAttrAndContentAsModified(t *testing.T) {
	d := t.TempDir()
	bin, cfg := filepath.Join(d, "helper"), filepath.Join(d, "app.conf")
	_ = os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755)
	_ = os.WriteFile(cfg, []byte("a=1\n"), 0o644)
	c := &FIMCollector{every: time.Second, paths: []string{d}, maxFiles: 100}
	if got := fimChanges(t, c); len(got) != 0 {
		t.Fatalf("baseline must be silent: %v", got)
	}

	if err := os.Chmod(bin, 0o755|os.ModeSetuid); err != nil { // chmod u+s, content unchanged
		t.Fatal(err)
	}
	_ = os.WriteFile(cfg, []byte("a=2\n"), 0o644)
	_ = os.WriteFile(filepath.Join(d, "new.sh"), []byte("x"), 0o700)
	got := fimChanges(t, c)
	if p := got["helper"]; p == nil || p["change"] != "attr" || p["mode"] != "4755" {
		t.Fatalf("setuid: %v", p)
	}
	if p := got["app.conf"]; p == nil || p["change"] != "modified" || p["mode"] != "0644" {
		t.Fatalf("content change: %v", p)
	}
	if p := got["new.sh"]; p == nil || p["change"] != "created" || p["mode"] != "0700" {
		t.Fatalf("create: %v", p)
	}

	_ = os.Remove(cfg)
	if p := fimChanges(t, c)["app.conf"]; p == nil || p["change"] != "deleted" || p["mode"] != nil {
		t.Fatalf("delete: %v", p)
	}
}

// One large directory listed first used to consume the whole budget (SkipAll), leaving every
// later watch path, such as cron or sudoers, silently unwatched.
func TestFIMBudgetIsPerPathAndOverflowIsReported(t *testing.T) {
	big, small := t.TempDir(), t.TempDir()
	for i := 0; i < 5; i++ {
		_ = os.WriteFile(filepath.Join(big, "f"+itoa(int64(i))), []byte("x"), 0o644)
	}
	c := &FIMCollector{every: time.Second, paths: []string{big, small}, maxFiles: 3}
	fimChanges(t, c)
	_ = os.WriteFile(filepath.Join(small, "cronjob"), []byte("* * * * * root sh"), 0o644)
	got := fimChanges(t, c)
	if p := got["cronjob"]; p == nil || p["change"] != "created" {
		t.Fatalf("a file in the second watch path was missed: %v", got)
	}
	if m := got["#fim_files_unwatched"]; m == nil || m["value"] != 2.0 {
		t.Fatalf("overflow not reported: %v", got)
	}
}

func TestModeString(t *testing.T) {
	cases := map[os.FileMode]string{0o644: "0644", 0o755 | os.ModeSetuid: "4755",
		0o2755&0o777 | os.ModeSetgid: "2755", 0o777 | os.ModeSticky: "1777", 0: "0000"}
	for m, want := range cases {
		if got := modeString(m); got != want {
			t.Errorf("modeString(%v) = %s, want %s", m, got, want)
		}
	}
}

func TestFIMExpandsGlobWatchPaths(t *testing.T) {
	home := t.TempDir()
	c := &FIMCollector{every: time.Second, paths: []string{filepath.Join(home, "*", ".ssh")}, maxFiles: 10}
	fimChanges(t, c)
	_ = os.MkdirAll(filepath.Join(home, "bob", ".ssh"), 0o700) // a user created after start
	_ = os.WriteFile(filepath.Join(home, "bob", ".ssh", "authorized_keys"), []byte("ssh-ed25519 AAA"), 0o600)
	if p := fimChanges(t, c)["authorized_keys"]; p == nil || p["change"] != "created" {
		t.Fatal("authorized_keys in a new home directory was not seen")
	}
}
