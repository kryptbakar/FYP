package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeAccounts edits a shadow file the way usermod -L/-U/-e does. The real usermod is
// exercised by account_lab_test.go.
func fakeAccounts(t *testing.T, line string) *accounts {
	t.Helper()
	dir := t.TempDir()
	a := &accounts{shadow: filepath.Join(dir, "shadow"), stateDir: filepath.Join(dir, "state")}
	write := func(l string) {
		if err := os.WriteFile(a.shadow, []byte("root:*:19000:0:99999:7:::\n"+l+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(line)
	a.usermod = func(args ...string) (bool, string) {
		l, f, err := a.entry(args[len(args)-1])
		if err != nil {
			return false, err.Error()
		}
		_ = l
		for i := 0; i < len(args)-1; i++ {
			switch args[i] {
			case "-L":
				if !strings.HasPrefix(f[1], "!") {
					f[1] = "!" + f[1]
				}
			case "-U":
				f[1] = strings.TrimPrefix(f[1], "!")
			case "-e":
				i++
				f[7] = map[string]string{"1": "1", "": "", "2030-01-01": "21915"}[args[i]]
			}
		}
		write(strings.Join(f, ":"))
		return true, ""
	}
	return a
}

func TestDisableThenEnableRestoresTheAccountExactly(t *testing.T) {
	for name, line := range map[string]string{
		"ordinary":              "mallory:$y$hash:19700:0:99999:7:::",
		"already locked":        "mallory:!$y$hash:19700:0:99999:7:::",
		"already has an expiry": "mallory:$y$hash:19700:0:99999:7::21915:",
	} {
		t.Run(name, func(t *testing.T) {
			a := fakeAccounts(t, line)
			p := map[string]any{"user": "mallory"}
			if ok, out := a.Disable(p); !ok {
				t.Fatal(out)
			}
			if ok, out := a.Disable(p); !ok { // a repeat must not overwrite the first record
				t.Fatal(out)
			}
			if _, f, _ := a.entry("mallory"); f[7] != "1" || !strings.HasPrefix(f[1], "!") {
				t.Fatalf("not disabled: %v", f)
			}
			ok, out := a.Enable(p)
			if !ok || !strings.Contains(out, "restored exactly") {
				t.Fatalf("enable: %v %s", ok, out)
			}
			if got, _, _ := a.entry("mallory"); got != line {
				t.Fatalf("got  %s\nwant %s", got, line)
			}
		})
	}
}

func TestDisableNeverReportsAFalseSuccess(t *testing.T) {
	a := fakeAccounts(t, "mallory:$y$hash:19700:0:99999:7:::")
	a.usermod = func(...string) (bool, string) { return true, "" } // claims success, does nothing
	if ok, out := a.Disable(map[string]any{"user": "mallory"}); ok {
		t.Fatal("reported disabled: " + out)
	}
}

func TestAccountActionsRefuseBadInput(t *testing.T) {
	a := fakeAccounts(t, "mallory:$y$hash:19700:0:99999:7:::")
	called := false
	a.usermod = func(...string) (bool, string) { called = true; return true, "" }
	for _, u := range []any{nil, "", "-R", "a b", "nobody-here"} {
		if ok, _ := a.Disable(map[string]any{"user": u}); ok {
			t.Errorf("disabled %v", u)
		}
	}
	if ok, _ := a.Enable(map[string]any{"user": "mallory"}); ok {
		t.Error("enabled an account this agent never disabled")
	}
	if called {
		t.Error("usermod ran for a refused request")
	}
}
