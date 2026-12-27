package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestDecoysAreLookalikesAndUnique(t *testing.T) {
	for _, k := range []string{"aws", "pgpass", "env", "sshkey"} {
		a, err := decoyContent(k)
		b, _ := decoyContent(k)
		if err != nil || a == b || len(a) < 40 {
			t.Errorf("%s: err=%v same=%v len=%d", k, err, a == b, len(a))
		}
		if strings.Contains(strings.ToLower(a), "decoy") || strings.Contains(strings.ToLower(a), "vyrex") {
			t.Errorf("%s gives itself away", k)
		}
	}
	if _, err := decoyContent("nope"); err == nil {
		t.Error("unknown kind accepted")
	}
}

func TestPlantNeverOverwritesAndSurvivesARestart(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.WriteFile(real, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, ".aws", "credentials")
	specs := []string{real + "=aws", p + "=aws", "relative=aws", filepath.Join(dir, "a/b/c") + "=aws"}
	s := plantDecoys(specs, state, quiet())
	if got := s.paths(); len(got) != 1 || got[0] != p {
		t.Fatalf("planted %v", got)
	}
	if b, _ := os.ReadFile(real); string(b) != "mine" {
		t.Fatal("a real file was changed")
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 || time.Since(st.ModTime()) < 24*time.Hour {
		t.Errorf("mode %v, modified %v", st.Mode(), st.ModTime())
	}
	first, _ := s.get(p)
	again, ok := plantDecoys(specs, state, quiet()).get(p)
	if !ok || again != first {
		t.Error("the decoy was not recognised after a restart")
	}
}

func TestCollectorArmsThenReportsATamperedDecoyOnce(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k")
	c := &DecoyCollector{set: plantDecoys([]string{p + "=env"}, t.TempDir(), quiet()), readsWatched: func() bool { return false }}
	next := func() []Sample { s, _ := c.Collect(context.Background()); return s }
	if s := next(); len(s) != 1 || s[0].Payload["action"] != "decoy_armed" || s[0].Payload["reads_watched"] != false {
		t.Fatalf("%v", s)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if s := next(); len(s) != 1 || s[0].Payload["action"] != "decoy_touched" || s[0].Payload["change"] != "deleted" {
		t.Fatalf("%v", s)
	}
	if s := next(); len(s) != 0 {
		t.Fatalf("reported twice: %v", s)
	}
}

func TestATamperedDecoyIsNoticedBetweenTwoConfirmations(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k")
	c := &DecoyCollector{every: 5 * time.Minute, set: plantDecoys([]string{"none", p + "=env"}, t.TempDir(), quiet()), readsWatched: func() bool { return false }}
	next := func() []Sample { s, _ := c.Collect(context.Background()); return s }
	if c.Interval() > decoyLook {
		t.Fatalf("looks only every %s", c.Interval())
	}
	if s := next(); len(s) != 1 {
		t.Fatalf("%v", s)
	}
	if s := next(); len(s) != 0 {
		t.Fatalf("said 'still in place' again at once: %v", s)
	}
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := next(); len(s) != 1 || s[0].Payload["change"] != "modified" {
		t.Fatalf("%v", s)
	}
}

func TestAProgramReadingADecoyIsNamed(t *testing.T) {
	for _, tc := range []struct {
		decoys map[string]decoy
		want   string
	}{{map[string]decoy{"/etc/shadow": {Path: "/etc/shadow", Kind: "aws"}}, "decoy_touched"}, {nil, "file_read"}} {
		a := testAssembler()
		a.decoys = &decoySet{files: tc.decoys}
		feed(a, 7, `1300|arch=c00000b7 syscall=56 success=yes exit=3 ppid=10 pid=11 auid=1000 uid=0 euid=0 tty=pts0 ses=4 comm="cat" exe="/usr/bin/cat" key="vyrex-read"`,
			`1307|cwd="/etc"`, `1302|item=0 name="shadow" nametype=NORMAL`)
		out, _ := a.drain(time.Now())
		if len(out) != 1 || out[0].Payload["action"] != tc.want || out[0].Payload["path"] != "/etc/shadow" || out[0].Payload["exe"] == "" {
			t.Fatalf("%+v", out)
		}
	}
}
