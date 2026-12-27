package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// A small Ubuntu host as files.
func ubuntuHost(t *testing.T) hostFiles {
	t.Helper()
	root := t.TempDir()
	for name, body := range map[string]string{
		"etc/passwd": "root:x:0:0::/root:/bin/bash\n",
		"etc/os-release":            "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.1 LTS (Noble Numbat)\"\nVERSION_CODENAME=noble\nID=ubuntu\n",
		"proc/sys/kernel/osrelease": "6.8.0-45-generic\n",
		"proc/cmdline":              "BOOT_IMAGE=/vmlinuz root=/dev/sda1\n",
		"var/lib/dpkg/status": "Package: bash\nStatus: install ok installed\nArchitecture: amd64\nSource: bash (5.2.21-2ubuntu3)\nVersion: 5.2.21-2ubuntu4\nDescription: a shell\n Version: 9.9 is what this line of the description says\n\n" +
			"Package: nginx\nStatus: deinstall ok config-files\nArchitecture: amd64\nVersion: 1.24.0-2\n\n" +
			"Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nSource: glibc\nVersion: 2.39-0ubuntu8.3\n",
		"proc/net/tcp": "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
			"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111 1\n" +
			"   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 112 1\n" +
			"   2: 0500000A:0016 0900000A:115C 01 00000000:00000000 00:00000000 00000000     0        0 113 1\n",
		"proc/net/tcp6": "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
			"   0: 0000000000000000FFFF00000500000A:C350 0000000000000000FFFF0000097100CB:01BB 01 00000000:00000000 00:00000000 00000000     0        0 114 1\n" +
			"   1: B80D0120000000000000000001000000:C351 B80D0120000000000000000002000000:01BB 01 00000000:00000000 00:00000000 00000000     0        0 115 1\n",
		"proc/net/udp":                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n    0: 0500000A:D431 08080808:0035 01 00000000:00000000 00:00000000 00000000     0        0 116 2 0 0\n",
		"run/systemd/sessions/4":      "UID=1000\nUSER=alice\nSTATE=active\nREMOTE=1\nCLASS=user\nTTY=pts/0\nREMOTE_HOST=10.0.0.9\nREALTIME=1800000000000000\n",
		"run/systemd/sessions/c1":     "UID=120\nUSER=gdm\nSTATE=active\nCLASS=greeter\n",
		"run/systemd/sessions/4.ref":  "",
		"run/systemd/sessions/closed": "USER=bob\nSTATE=closing\nCLASS=user\n",
	} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fd := filepath.Join(root, "proc/812/fd")
	if err := os.MkdirAll(fd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[111]", filepath.Join(fd, "3")); err != nil {
		t.Fatal(err)
	}
	return hostFiles{root: root}
}

func TestAHostWithoutOsqueryStillSaysWhatItIs(t *testing.T) {
	c := newOsqueryCollector(30*time.Second, time.Hour, quietLog{})
	c.own, c.bin = ubuntuHost(t), "no-such-program"
	got, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	osv := byQuery(got, "os_version")
	if len(osv) != 1 {
		t.Fatalf("no operating system: %v", got)
	}
	cols := osv[0].Payload["columns"].(map[string]any)
	if cols["name"] != "Ubuntu" || cols["codename"] != "noble" || cols["major"] != "24" || cols["minor"] != "04" || cols["version"] != "24.04.1 LTS (Noble Numbat)" {
		t.Fatalf("operating system: %v", cols)
	}
	pk := byQuery(got, "deb_packages")
	if len(pk) != 2 || pk[0].Payload["snapshot_rows"] != 2 || pk[0].Payload["snapshot"] == "" {
		t.Fatalf("a removed package is not installed, and the list states its size: %v", pk)
	}
	bash := pk[0].Payload["columns"].(map[string]any)
	if bash["name"] != "bash" || bash["version"] != "5.2.21-2ubuntu4" || bash["source"] != "bash (5.2.21-2ubuntu3)" {
		t.Fatalf("bash: %v", bash)
	}
	ssh := byQuery(got, "listening_ports")[0].Payload["columns"].(map[string]any)
	if ssh["port"] != "22" || ssh["pid"] != "812" || ssh["protocol"] != "6" || ssh["address"] != "0.0.0.0" {
		t.Fatalf("listening: %v", ssh)
	}
	in := byQuery(got, "logged_in_users")
	if len(in) != 1 || in[0].Payload["columns"].(map[string]any)["user"] != "alice" || in[0].Payload["columns"].(map[string]any)["time"] != "1800000000" {
		t.Fatalf("logins: %v", in)
	}
	if k := byQuery(got, "kernel_info"); len(k) != 1 || k[0].Payload["columns"].(map[string]any)["version"] != "6.8.0-45-generic" {
		t.Fatalf("kernel: %v", k)
	}
	if again, _ := c.Collect(context.Background()); len(byQuery(again, "deb_packages")) != 0 {
		t.Fatal("the package list goes once an hour, not at every look")
	}
}

func TestAQueryThatOsqueryFailsIsAnsweredByTheAgent(t *testing.T) {
	c := newOsqueryCollector(30*time.Second, time.Hour, quietLog{})
	c.own = ubuntuHost(t)
	c.run = func(context.Context, string, string) ([]map[string]any, error) {
		return nil, errors.New("database is locked")
	}
	if n := len(byQuery(c.collect(context.Background(), "osqueryi"), "deb_packages")); n != 2 {
		t.Fatalf("%d packages", n)
	}
}

func TestNoPackageDatabaseIsNotAnEmptyHost(t *testing.T) {
	c := newOsqueryCollector(30*time.Second, time.Hour, quietLog{})
	c.own, c.bin = hostFiles{root: t.TempDir()}, "no-such-program"
	if got, _ := c.Collect(context.Background()); len(got) != 0 || !c.lastInventory.IsZero() {
		t.Fatalf("nothing can be read here, so nothing may be claimed: %v", got)
	}
}

func TestTheNetworkViewHasBothFamiliesUDPAndTheRightDirection(t *testing.T) {
	c := &NetworkCollector{max: 100, host: ubuntuHost(t)}
	got, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{ // remote:port -> proto and direction
		"10.0.0.9:4444": "tcp inbound", "203.0.113.9:443": "tcp outbound", "2001:db8::2:443": "tcp outbound", "8.8.8.8:53": "udp outbound"}
	for _, s := range got {
		p := s.Payload
		if p["remote_port"] == 0 {
			continue
		}
		key := p["remote_ip"].(string) + ":" + strconv.Itoa(p["remote_port"].(int))
		if want[key] != p["proto"].(string)+" "+p["direction"].(string) {
			t.Errorf("%s: %v %v, want %q", key, p["proto"], p["direction"], want[key])
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Fatalf("not seen: %v", want)
	}
	c.max = 4
	if got, _ = c.Collect(context.Background()); len(got) != 4 || got[3].Payload["remote_port"] == 0 {
		t.Fatal("the limit must cut listening ports before connections to other machines")
	}
}
