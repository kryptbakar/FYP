package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func put(t *testing.T, root, name, text string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func TestSSHSettingsAreReadLikeTheServerReadsThem(t *testing.T) {
	for name, c := range map[string]struct{ main, inc, want string }{
		"nothing written: the server's own default":        {"#PermitRootLogin yes\nPort 22\n", "", "prohibit-password"},
		"the first value counts":                           {"PermitRootLogin no\nPermitRootLogin yes\n", "", "no"},
		"an included file above it wins":                   {"Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n", "permitrootlogin YES\n", "yes"},
		"below a Match line it holds for some people only": {"Match User backup\n  PermitRootLogin no\n", "", "prohibit-password"},
	} {
		root := t.TempDir()
		put(t, root, "etc/ssh/sshd_config", c.main, 0o644)
		if c.inc != "" {
			put(t, root, "etc/ssh/sshd_config.d/50-cloud.conf", c.inc, 0o644)
		}
		rows, ok := hostFiles{root}.settings()
		if !ok || rows[0]["permitrootlogin"] != c.want || rows[0]["ssh_server"] != "present" {
			t.Errorf("%s: %v, wanted %s", name, rows, c.want)
		}
	}
}

func TestWhatCannotBeReadIsLeftOut(t *testing.T) {
	root := t.TempDir()
	put(t, root, "etc/passwd", "root:x:0:0::/root:/bin/sh\n", 0o644)
	put(t, root, "etc/shadow", "root:*:1::::::\n", 0o640)
	put(t, root, "etc/login.defs", "# PASS_MAX_DAYS 1\nPASS_MAX_DAYS\t99999\n", 0o644)
	put(t, root, "sys/module/apparmor/parameters/enabled", "Y\n", 0o644)
	rows, _ := hostFiles{root}.settings()
	r := rows[0]
	if r["ssh_server"] != "absent" || r["permitrootlogin"] != nil || r["passwd_mode"] != "0644" || r["shadow_mode"] != "0640" || r["pass_max_days"] != "99999" || r["apparmor_enabled"] != "Y" {
		t.Fatal(r)
	}
	if os.Getuid() != 0 {
		put(t, root, "etc/ssh/sshd_config", "PermitRootLogin no\n", 0)
		if rows, _ := (hostFiles{root}).settings(); rows[0]["permitrootlogin"] != nil || rows[0]["ssh_server"] != "present" {
			t.Fatalf("a file the agent may not read is not an answer: %v", rows)
		}
	}
	if rows, ok := (hostFiles{t.TempDir()}).settings(); ok {
		t.Fatalf("nothing can be read here, so nothing may be claimed: %v", rows)
	}
}

func TestSettingsGoWithTheInventory(t *testing.T) {
	c := newOsqueryCollector(30*time.Second, time.Hour, quietLog{})
	c.own, c.bin = ubuntuHost(t), "no-such-program"
	got, _ := c.Collect(context.Background())
	if len(byQuery(got, "host_settings")) != 1 {
		t.Fatal("no settings were sent")
	}
}
