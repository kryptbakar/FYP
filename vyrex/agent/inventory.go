package main

import (
	"bufio"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// What the osquery collector asks osqueryi, read by the agent itself.
//
// Until 2026-12-27 a host without osqueryi sent no operating system, no package list, no listening
// ports and no logins. The agent said so in one log line, and the console showed a healthy host with
// no vulnerabilities. Everything here is a plain file on Debian and Ubuntu, so osquery is now
// optional: it is used when it is installed and answers. The rows have the same names and the same
// text values as osquery's, because enrichment, compliance and the blast-radius preview read them.
type hostFiles struct{ root string }

func (h hostFiles) path(p string) string { return filepath.Join(h.root, p) }

// rows answers one query of the pack. ok is false when this host has no such file at all, which is
// not the same as an empty answer.
func (h hostFiles) rows(name string) (rows []map[string]any, ok bool) {
	switch name {
	case "os_version":
		return h.osVersion()
	case "kernel_info":
		return h.kernel()
	case "deb_packages":
		return h.packages()
	case "listening_ports":
		return h.ports()
	case "logged_in_users":
		return h.logins()
	case "host_settings":
		return h.settings()
	}
	return nil, false
}

func (h hostFiles) osVersion() ([]map[string]any, bool) {
	b, err := os.ReadFile(h.path("etc/os-release"))
	if err != nil {
		if b, err = os.ReadFile(h.path("usr/lib/os-release")); err != nil {
			return nil, false
		}
	}
	kv := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, found := strings.Cut(strings.TrimSpace(line), "=")
		if found && !strings.HasPrefix(k, "#") {
			kv[k] = strings.Trim(v, `"'`)
		}
	}
	if kv["ID"] == "" && kv["NAME"] == "" {
		return nil, false
	}
	version := kv["VERSION"]
	if version == "" {
		version = kv["VERSION_ID"]
	}
	major, rest, _ := strings.Cut(kv["VERSION_ID"], ".")
	minor, _, _ := strings.Cut(rest, ".")
	return []map[string]any{{"name": kv["NAME"], "version": version, "platform": kv["ID"], "codename": kv["VERSION_CODENAME"],
		"major": major, "minor": minor}}, true
}

func (h hostFiles) kernel() ([]map[string]any, bool) {
	v := readTrimmed(h.path("proc/sys/kernel/osrelease"))
	if v == "" {
		return nil, false
	}
	return []map[string]any{{"version": v, "arguments": readTrimmed(h.path("proc/cmdline"))}}, true
}

// packages reads dpkg's own database. Only what is installed now: a removed package keeps an entry
// ("deinstall ok config-files") as long as its configuration files are there.
func (h hostFiles) packages() ([]map[string]any, bool) {
	files, _ := filepath.Glob(h.path("var/lib/dpkg/status.d/*")) // images without a package manager
	if _, err := os.Stat(h.path("var/lib/dpkg/status")); err == nil {
		files = append(files, h.path("var/lib/dpkg/status"))
	}
	var out []map[string]any
	for _, file := range files {
		if strings.HasSuffix(file, ".md5sums") {
			continue
		}
		f, err := os.Open(file)
		if err != nil {
			return nil, false // half a list would read as "the other half was removed"
		}
		p := map[string]string{}
		flush := func() {
			if p["Package"] != "" && p["Version"] != "" && (p["Status"] == "" || strings.HasSuffix(p["Status"], " installed")) {
				out = append(out, map[string]any{"name": p["Package"], "version": p["Version"], "source": p["Source"], "arch": p["Architecture"]})
			}
			p = map[string]string{}
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := sc.Text()
			if line == "" {
				flush()
				continue
			}
			if line[0] == ' ' || line[0] == '\t' {
				continue // a further line of the field above
			}
			if k, v, found := strings.Cut(line, ":"); found {
				p[k] = strings.TrimSpace(v)
			}
		}
		flush()
		err = sc.Err()
		f.Close()
		if err != nil {
			return nil, false
		}
	}
	return out, len(out) > 0
}

type socket struct {
	proto         string // tcp or udp
	state         string
	local, remote netip.AddrPort
	inode         uint64
}

// sockets reads one table of /proc/net. An IPv4 connection of a program that listens on both
// families is written as ::ffff:203.0.113.9 in the IPv6 table; it is returned as the IPv4 address
// it is.
func (h hostFiles) sockets(table string) []socket {
	b, err := os.ReadFile(h.path("proc/net/" + table))
	if err != nil {
		return nil
	}
	var out []socket
	for i, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 10 {
			continue
		}
		l, ok1 := procAddr(f[1])
		r, ok2 := procAddr(f[2])
		if !ok1 || !ok2 {
			continue
		}
		ino, _ := strconv.ParseUint(f[9], 10, 64)
		out = append(out, socket{proto: table[:3], state: f[3], local: l, remote: r, inode: ino})
	}
	return out
}

// procAddr decodes "0100007F:1F90" and the 32-digit IPv6 form: words of four bytes, each in the
// machine's (little-endian) order.
func procAddr(s string) (netip.AddrPort, bool) {
	addr, port, found := strings.Cut(s, ":")
	b, err := hex.DecodeString(addr)
	n, err2 := strconv.ParseUint(port, 16, 16)
	if !found || err != nil || err2 != nil || (len(b) != 4 && len(b) != 16) {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, ok := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(a.Unmap(), uint16(n)), ok
}

const maxPorts = 200

func (h hostFiles) ports() ([]map[string]any, bool) {
	if _, err := os.Stat(h.path("proc/net/tcp")); err != nil {
		return nil, false
	}
	var open []socket
	want := map[uint64]int{}
	for _, t := range []struct{ table, state string }{{"tcp", "0A"}, {"tcp6", "0A"}, {"udp", "07"}, {"udp6", "07"}} {
		for _, s := range h.sockets(t.table) {
			if s.state == t.state && s.local.Port() != 0 && len(open) < maxPorts {
				open = append(open, s)
				want[s.inode] = -1
			}
		}
	}
	h.owners(want)
	var out []map[string]any
	seen := map[string]bool{}
	for _, s := range open {
		proto := "6"
		if s.proto == "udp" {
			proto = "17"
		}
		row := map[string]any{"pid": strconv.Itoa(want[s.inode]), "port": strconv.Itoa(int(s.local.Port())), "protocol": proto, "address": s.local.Addr().String()}
		key := row["pid"].(string) + "|" + row["port"].(string) + "|" + proto + "|" + row["address"].(string)
		if !seen[key] {
			seen[key] = true
			out = append(out, row)
		}
	}
	return out, true
}

// owners fills in which process holds each socket; -1 stays where this agent may not look.
func (h hostFiles) owners(want map[uint64]int) {
	if len(want) == 0 {
		return
	}
	ents, _ := os.ReadDir(h.path("proc"))
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		for ino := range socketInodes(h.path("proc/" + e.Name() + "/fd")) {
			if old, ok := want[ino]; ok && old == -1 {
				want[ino] = pid
			}
		}
	}
}

// logins reads what systemd-logind keeps about each session.
func (h hostFiles) logins() ([]map[string]any, bool) {
	ents, err := os.ReadDir(h.path("run/systemd/sessions"))
	if err != nil {
		return nil, false
	}
	var out []map[string]any
	for _, e := range ents {
		b, err := os.ReadFile(h.path("run/systemd/sessions/" + e.Name()))
		if err != nil || strings.HasSuffix(e.Name(), ".ref") {
			continue
		}
		kv := map[string]string{}
		for _, line := range strings.Split(string(b), "\n") {
			if k, v, found := strings.Cut(line, "="); found {
				kv[k] = strings.Trim(v, `"`)
			}
		}
		if kv["USER"] == "" || kv["STATE"] == "closing" || !strings.HasPrefix(kv["CLASS"]+"user", "user") {
			continue
		}
		row := map[string]any{"user": kv["USER"], "host": kv["REMOTE_HOST"], "tty": kv["TTY"], "time": ""}
		if us, err := strconv.ParseInt(kv["REALTIME"], 10, 64); err == nil {
			row["time"] = strconv.FormatInt(us/1_000_000, 10)
		}
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["time"].(string) < out[j]["time"].(string) })
	return out, true
}
