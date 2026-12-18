package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

func TestFIMSetidPathsReportOnlyFilesGainingSetuidOrSetgid(t *testing.T) {
	d := t.TempDir()
	tmp := filepath.Join(d, "tmp")
	_ = os.Mkdir(tmp, 0o755)
	evil, junk := filepath.Join(tmp, "evilBinary"), filepath.Join(tmp, "cache.dat")
	_ = os.WriteFile(evil, []byte("x"), 0o755)
	_ = os.WriteFile(junk, []byte("x"), 0o644)
	c := &FIMCollector{every: time.Second, paths: nil, setid: []string{tmp}, maxFiles: 100}
	if got := fimChanges(t, c); len(got) != 0 {
		t.Fatalf("baseline must be silent: %v", got)
	}
	// busy-directory churn is not reported: content changes, new and deleted plain files
	_ = os.WriteFile(junk, []byte("changed"), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "new.tmp"), []byte("x"), 0o644)
	if got := fimChanges(t, c); len(got) != 0 {
		t.Fatalf("plain files in a setid-only path must stay quiet: %v", got)
	}
	// chmod u+s (Atomic T1548.001)
	if err := os.Chmod(evil, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	got := fimChanges(t, c)
	e := got["evilBinary"]
	if e == nil || e["change"] != "attr" || e["mode"] != "4755" {
		t.Fatalf("setuid gain must be an attr event with mode 4755: %v", got)
	}
	if _, hashed := e["sha256"]; hashed {
		t.Fatal("setid-only files are never hashed")
	}
	// a file created with setgid is reported too; nothing repeats on the next scan
	sg := filepath.Join(tmp, "sg")
	_ = os.WriteFile(sg, []byte("x"), 0o755)
	_ = os.Chmod(sg, 0o755|os.ModeSetgid)
	if got := fimChanges(t, c); got["sg"] == nil || got["sg"]["mode"] != "2755" || len(got) != 1 {
		t.Fatalf("setgid file: %v", got)
	}
	// losing the bit or being deleted is not reported from a setid-only path
	_ = os.Remove(evil)
	if got := fimChanges(t, c); len(got) != 0 {
		t.Fatalf("removal must stay quiet: %v", got)
	}
}

func TestFIMSetidWalkIsBounded(t *testing.T) {
	d := t.TempDir()
	for i := 0; i < 30; i++ {
		_ = os.WriteFile(filepath.Join(d, string(rune('a'+i%26))+string(rune('a'+i/26))), []byte("x"), 0o644)
	}
	c := &FIMCollector{every: time.Second, setid: []string{d}, maxFiles: 1} // bound: 20 entries
	_ = fimChanges(t, c)
	if got := fimChanges(t, c); got["#fim_files_unwatched"] == nil {
		t.Fatalf("a walk over its bound must be reported in fim_files_unwatched: %v", got)
	}
}

// Review finding (2026-12-19): a flood placed before a setuid file hid it on every scan, since
// each walk stopped at the same point. The walk now resumes where it stopped.
func TestFIMSetidFloodDelaysButCannotHideASetuidFile(t *testing.T) {
	d := t.TempDir()
	for i := 0; i < 45; i++ { // the flood: 45 plain files sorting before the drop
		_ = os.WriteFile(filepath.Join(d, fmt.Sprintf("a%02d", i)), []byte("x"), 0o644)
	}
	c := &FIMCollector{every: time.Second, setid: []string{d}, maxFiles: 1} // bound: 20 entries
	_ = fimChanges(t, c)                                                    // baseline
	drop := filepath.Join(d, "zz")
	_ = os.WriteFile(drop, []byte("x"), 0o755)
	_ = os.Chmod(drop, 0o755|os.ModeSetuid)
	for scan := 1; scan <= 4; scan++ {
		got := fimChanges(t, c)
		if e := got["zz"]; e != nil {
			if e["change"] != "attr" || e["mode"] != "4755" {
				t.Fatalf("setuid drop reported wrongly: %v", e)
			}
			return
		}
	}
	t.Fatal("a setuid file behind a 45-file flood was not seen in 4 scans of 20 entries")
}

// Setid files known at baseline, wherever the walk window is, are never reported again; one
// that existed before the agent started is in the baseline (not reported later as new).
func TestFIMSetidRotationDoesNotReReportKnownFiles(t *testing.T) {
	d := t.TempDir()
	for i := 0; i < 45; i++ {
		_ = os.WriteFile(filepath.Join(d, fmt.Sprintf("a%02d", i)), []byte("x"), 0o644)
	}
	for _, n := range []string{"a05s", "a30s", "zz-old"} {
		p := filepath.Join(d, n)
		_ = os.WriteFile(p, []byte("x"), 0o755)
		_ = os.Chmod(p, 0o755|os.ModeSetuid)
	}
	c := &FIMCollector{every: time.Second, setid: []string{d}, maxFiles: 1} // bound 20: three windows over 48 entries
	_ = fimChanges(t, c)
	for scan := 1; scan <= 6; scan++ {
		for k, v := range fimChanges(t, c) {
			if !strings.HasPrefix(k, "#") {
				t.Fatalf("scan %d re-reported a known setid file %s: %v", scan, k, v)
			}
		}
	}
}

func TestWalkBeforeMatchesWalkDirOrder(t *testing.T) {
	if !walkBefore("/t/a/x", "/t/a-b") || walkBefore("/t/a-b", "/t/a/x") {
		t.Fatal("a directory's children come before its later siblings")
	}
	if !walkBefore("/t/a", "/t/a/x") || !isAncestor("/t", "/t/a") || isAncestor("/t/a", "/t/ab") {
		t.Fatal("parent before child; ancestry by element")
	}
}
