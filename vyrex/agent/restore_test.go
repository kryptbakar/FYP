package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newFileResponder(t *testing.T) *Responder {
	return &Responder{cfg: Config{QuarantineDir: filepath.Join(t.TempDir(), "q")}}
}

func TestQuarantineThenRestoreReturnsTheFileExactly(t *testing.T) {
	r := newFileResponder(t)
	p := filepath.Join(t.TempDir(), "bin", "payload")
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte("not really malware"), 0o750)
	if ok, out := r.quarantine(map[string]any{"path": p}); !ok {
		t.Fatal(out)
	}
	if _, err := os.Stat(p); err == nil {
		t.Fatal("the file must be gone from its original place while quarantined")
	}
	ok, out := r.restoreFile(map[string]any{"path": p})
	if !ok || !strings.Contains(out, "unchanged") {
		t.Fatalf("restore: ok=%v %s", ok, out)
	}
	b, _ := os.ReadFile(p)
	st, _ := os.Stat(p)
	if string(b) != "not really malware" || st.Mode().Perm() != 0o750 {
		t.Fatalf("restored content/mode wrong: %q %o", b, st.Mode().Perm())
	}
}

func TestTwoFilesWithTheSameNameDoNotCollide(t *testing.T) {
	r := newFileResponder(t)
	a, b := filepath.Join(t.TempDir(), "payload"), filepath.Join(t.TempDir(), "payload")
	os.WriteFile(a, []byte("A"), 0o644)
	os.WriteFile(b, []byte("B"), 0o644)
	r.quarantine(map[string]any{"path": a})
	r.quarantine(map[string]any{"path": b})
	r.restoreFile(map[string]any{"path": a})
	r.restoreFile(map[string]any{"path": b})
	ga, _ := os.ReadFile(a)
	gb, _ := os.ReadFile(b)
	if string(ga) != "A" || string(gb) != "B" {
		t.Fatalf("files swapped or lost: %q %q", ga, gb)
	}
}

func TestRestoreRefusesToOverwriteOrRestoreAChangedFile(t *testing.T) {
	r := newFileResponder(t)
	p := filepath.Join(t.TempDir(), "payload")
	os.WriteFile(p, []byte("x"), 0o644)
	r.quarantine(map[string]any{"path": p})
	os.WriteFile(p, []byte("new file at the same path"), 0o644)
	if ok, out := r.restoreFile(map[string]any{"path": p}); ok || !strings.Contains(out, "overwritten") {
		t.Fatalf("must refuse to overwrite: %v %s", ok, out)
	}
	os.Remove(p)
	m, _, _ := r.findManifest(p)
	os.Chmod(m.Stored, 0o600)
	os.WriteFile(m.Stored, []byte("tampered"), 0o600)
	if ok, out := r.restoreFile(map[string]any{"path": p}); ok || !strings.Contains(out, "changed") {
		t.Fatalf("must refuse a changed file: %v %s", ok, out)
	}
}

func TestQuarantineRefusesNonRegularFiles(t *testing.T) {
	r := newFileResponder(t)
	d := t.TempDir()
	link := filepath.Join(d, "link")
	os.Symlink("/etc/passwd", link)
	if ok, _ := r.quarantine(map[string]any{"path": link}); ok {
		t.Fatal("a symlink must not be quarantined (it would move the link, not the target)")
	}
}

func TestRestoreWithoutARecordFails(t *testing.T) {
	if ok, _ := newFileResponder(t).restoreFile(map[string]any{"path": "/nope"}); ok {
		t.Fatal("restoring something never quarantined must fail")
	}
}
