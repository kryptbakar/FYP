package main

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// settings is one row with the security settings the CIS checks ask about: root login over SSH, the
// kernel's AppArmor, the modes of the account files, how long a password lives. osquery needs an
// extra table pack for these and the agent never had it, so "root login over SSH" answered
// "not applicable" on every host. A value the agent may not read is left out: unknown is not a pass.
func (h hostFiles) settings() ([]map[string]any, bool) {
	row := map[string]any{}
	conf := h.path("etc/ssh/sshd_config")
	if _, err := os.Stat(conf); err != nil {
		if _, etc := os.Stat(h.path("etc/passwd")); etc == nil && os.IsNotExist(err) {
			row["ssh_server"] = "absent" // on a host that shows its files; nothing readable is no answer
		}
	} else {
		row["ssh_server"] = "present"
		got := map[string]string{}
		if h.sshd(conf, got, 0) {
			for name, standard := range map[string]string{"permitrootlogin": "prohibit-password", "passwordauthentication": "yes", "permitemptypasswords": "no"} {
				if got[name] == "" {
					got[name] = standard // what sshd does when nothing is written
				}
				row[name] = got[name]
			}
		}
	}
	if v := readTrimmed(h.path("sys/module/apparmor/parameters/enabled")); v != "" {
		row["apparmor_enabled"] = v // Y or N, the kernel's own answer
	}
	for name, file := range map[string]string{"passwd_mode": "etc/passwd", "shadow_mode": "etc/shadow"} {
		if fi, err := os.Stat(h.path(file)); err == nil {
			row[name] = "0" + strconv.FormatUint(uint64(fi.Mode().Perm()), 8)
		}
	}
	if b, err := os.ReadFile(h.path("etc/login.defs")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) >= 2 && f[0] == "PASS_MAX_DAYS" {
				row["pass_max_days"] = f[1]
			}
		}
	}
	if len(row) == 0 {
		return nil, false
	}
	return []map[string]any{row}, true
}

// sshd reads a server configuration the way sshd does: the FIRST value of a keyword counts, an
// Include is read where it stands, and what follows a Match line holds only for some connections.
// False when a file of it could not be read: then nothing is known.
func (h hostFiles) sshd(file string, got map[string]string, depth int) bool {
	b, err := os.ReadFile(file)
	if err != nil || depth > 4 {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.FieldsFunc(strings.TrimSpace(line), func(r rune) bool { return r == ' ' || r == '\t' || r == '=' })
		if len(f) < 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		switch k := strings.ToLower(f[0]); k {
		case "match":
			return true
		case "include":
			for _, pat := range f[1:] {
				if !filepath.IsAbs(pat) {
					pat = "/etc/ssh/" + pat
				}
				files, _ := filepath.Glob(h.path(pat))
				sort.Strings(files)
				for _, inc := range files {
					if !h.sshd(inc, got, depth+1) {
						return false
					}
				}
			}
		default:
			if got[k] == "" {
				got[k] = strings.ToLower(strings.Trim(f[1], `"`))
			}
		}
	}
	return true
}
