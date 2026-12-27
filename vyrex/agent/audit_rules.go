package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
)

// Building the kernel audit rules (struct audit_rule_data, include/uapi/linux/audit.h). The
// encoding is plain bytes, so it is tested on any platform.

const (
	auditKeyPrefix = "vyrex-"

	audFilterExit    = 4
	audFilterPrepend = 0x10
	audNever         = 0
	audAlways        = 2

	audFieldPID   = 0
	audFieldArch  = 11
	audFieldPPID  = 18
	audFieldSucc  = 104
	audFieldWatch = 105
	audFieldPerm  = 106
	audFieldDir   = 107
	audFieldExe   = 112
	audFieldSaddr = 113
	audFieldArg0  = 200
	audFieldKey   = 210

	audOpEqual    = 0x40000000
	audOpBitMask  = 0x08000000 // any of these bits
	audOpBitTest  = 0x48000000 // all of these bits
	audPermWrite  = 2
	audPermRead   = 4
	audPermAttr   = 8
	auditRuleSize = 4 * (3 + 64*4 + 1)
)

type auditField struct {
	field, op, value uint32
	str              string // watch, dir, key
}

type auditRule struct {
	flags, action uint32
	syscalls      []int // nil = all
	fields        []auditField
}

func (r auditRule) encode() []byte {
	ne := binary.NativeEndian
	var strs []byte
	b := make([]byte, auditRuleSize)
	ne.PutUint32(b[0:], r.flags)
	ne.PutUint32(b[4:], r.action)
	ne.PutUint32(b[8:], uint32(len(r.fields)))
	mask, fields, values, flags := b[12:], b[12+256:], b[12+512:], b[12+768:]
	if r.syscalls == nil {
		for i := 0; i < 256; i++ {
			mask[i] = 0xff
		}
	}
	for _, n := range r.syscalls {
		w := (n / 32) * 4
		ne.PutUint32(mask[w:], ne.Uint32(mask[w:])|1<<(uint(n)%32))
	}
	for i, f := range r.fields {
		v := f.value
		if f.str != "" {
			v = uint32(len(f.str))
			strs = append(strs, f.str...)
		}
		ne.PutUint32(fields[i*4:], f.field)
		ne.PutUint32(values[i*4:], v)
		ne.PutUint32(flags[i*4:], f.op)
	}
	ne.PutUint32(b[auditRuleSize-4:], uint32(len(strs)))
	return append(b, strs...)
}

// namesProcess: the rule applies to one process (the agent) or its children.
func (r auditRule) namesProcess(pid int) bool {
	for _, f := range r.fields {
		if (f.field == audFieldPID || f.field == audFieldPPID) && f.value == uint32(pid) {
			return true
		}
	}
	return false
}

// loadedForm is the rule as the kernel keeps it: "put this one first" is an order, not part of
// the rule. Asked for with the flag, a loaded rule is neither found for removal nor refused as a
// duplicate.
func loadedForm(rule []byte) []byte {
	b := append([]byte(nil), rule...)
	ne := binary.NativeEndian
	ne.PutUint32(b, ne.Uint32(b)&^audFilterPrepend)
	return b
}

func eq(field, value uint32) auditField {
	return auditField{field: field, op: audOpEqual, value: value}
}
func auditKey(k string) auditField {
	return auditField{field: audFieldKey, op: audOpEqual, str: auditKeyPrefix + k}
}

// auditSyscalls names the syscall numbers of one architecture (audit_sys_*.go).
type auditSyscalls struct {
	arch   uint32
	number map[string]int
}

func (s auditSyscalls) list(names ...string) []int {
	var out []int
	for _, n := range names {
		if v, ok := s.number[n]; ok {
			out = append(out, v)
		}
	}
	return out
}

func (s auditSyscalls) names() map[int]string {
	out := map[int]string{}
	for k, v := range s.number {
		out[v] = k
	}
	return out
}

// auditSyscallRules are the rules that do not depend on which files exist. The first two keep
// the agent's own work, and the helpers it starts, out of the log.
func auditSyscallRules(s auditSyscalls, selfPID int) []auditRule {
	never := func(f uint32) auditRule {
		return auditRule{flags: audFilterExit | audFilterPrepend, action: audNever,
			fields: []auditField{eq(f, uint32(selfPID))}}
	}
	out := []auditRule{never(audFieldPID), never(audFieldPPID)}
	// dpkg unpacks thousands of files under /usr in one installation. They are the package
	// manager's own, recorded in its database, so the kernel drops them before they cost
	// anything. What dpkg writes in /etc, and everything package scripts do, is still seen.
	for _, pm := range []string{"/usr/bin/dpkg", "/usr/bin/rpm"} {
		if _, err := os.Stat(pm); err == nil {
			out = append(out, auditRule{flags: audFilterExit | audFilterPrepend, action: audNever, fields: []auditField{
				{field: audFieldExe, op: audOpEqual, str: pm}, {field: audFieldDir, op: audOpEqual, str: "/usr"}}})
		}
	}
	add := func(key string, nrs []int, extra ...auditField) {
		if len(nrs) == 0 {
			return
		}
		f := append([]auditField{eq(audFieldArch, s.arch)}, extra...)
		out = append(out, auditRule{flags: audFilterExit, action: audAlways, syscalls: nrs, fields: append(f, auditKey(key))})
	}
	ok := eq(audFieldSucc, 1)
	add("exec", s.list("execve", "execveat"), ok)
	for _, fam := range []uint32{2, 10} { // AF_INET, AF_INET6: unix sockets are not wanted
		add("connect", s.list("connect"), eq(audFieldSaddr, fam))
		add("bind", s.list("bind"), eq(audFieldSaddr, fam), ok)
	}
	// SOCK_RAW is 3, under the non-blocking and close-on-exec flags; no other type has both bits.
	raw := auditField{field: audFieldArg0 + 1, op: audOpBitTest, value: 3}
	add("raw_socket", s.list("socket"), eq(audFieldArg0, 2), raw, ok)
	add("raw_socket", s.list("socket"), eq(audFieldArg0, 10), raw, ok)
	add("raw_socket", s.list("socket"), eq(audFieldArg0, 17), ok) // AF_PACKET: every type of it sees the wire
	add("bpf_load", s.list("bpf"), eq(audFieldArg0, 5), ok)       // BPF_PROG_LOAD
	for _, req := range []uint32{16, 0x4206, 4, 5, 0x4205} {      // ATTACH, SEIZE, POKETEXT, POKEDATA, SETREGSET
		add("ptrace", s.list("ptrace"), eq(audFieldArg0, req))
	}
	add("module_load", s.list("init_module", "finit_module"))
	add("module_unload", s.list("delete_module"))
	add("process_write", s.list("process_vm_writev"))
	add("memfd", s.list("memfd_create"), ok)
	add("kexec", s.list("kexec_load", "kexec_file_load"))
	add("time_change", s.list("settimeofday", "clock_settime"), ok)
	add("hostname_change", s.list("sethostname"), ok)
	add("mount", s.list("mount"), ok)
	add("namespace", s.list("unshare", "setns"), ok)
	setid := uint32(0o6000)
	for _, m := range []struct {
		call string
		arg  uint32
	}{{"fchmodat", 2}, {"fchmod", 1}, {"chmod", 1}} {
		add("setid", s.list(m.call), ok, auditField{field: audFieldArg0 + m.arg, op: audOpBitMask, value: setid})
	}
	return out
}

// Files whose reading is worth an event, and places whose changes are. Globs are expanded on
// the host; a file that does not exist yet is still watched if its directory does.
var (
	defaultAuditRead = []string{"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d",
		"/etc/security/opasswd", "/etc/ssh", "/root/.ssh", "/home/*/.ssh",
		"/root/.bash_history", "/home/*/.bash_history", "/root/.zsh_history", "/home/*/.zsh_history",
		"/root/.mysql_history", "/home/*/.mysql_history", "/root/.aws", "/home/*/.aws", "/root/.docker", "/home/*/.docker",
		"/root/.kube", "/home/*/.kube", "/root/.gnupg", "/home/*/.gnupg", "/root/.netrc", "/home/*/.netrc",
		"/root/.git-credentials", "/home/*/.git-credentials", "/root/.config/gcloud", "/home/*/.config/gcloud",
		"/root/.azure", "/home/*/.azure", "/root/.mozilla", "/home/*/.mozilla", "/home/*/.config/google-chrome",
		"/home/*/.config/chromium", "/etc/krb5.keytab", "/var/lib/sss/secrets", "/etc/pam.d", "/etc/security"}
	defaultAuditWrite = []string{"/etc", "/boot", "/usr/local", "/usr/bin", "/usr/sbin", "/usr/lib/systemd", "/usr/lib/modules",
		"/usr/lib/security", "/var/spool/cron", "/var/spool/at", "/var/log", "/var/www", "/srv", "/usr/share/nginx",
		"/usr/share/autostart", "/usr/share/dbus-1", "/usr/lib/python3/dist-packages",
		"/var/mail", "/run/utmp", "/root/.ssh", "/home/*/.ssh", "/root/.config", "/home/*/.config",
		"/root/.local", "/home/*/.local"}
	// Files in a home directory that a shell, editor or session reads at start, and histories.
	homeDotfiles = []string{".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_logout", ".bash_aliases",
		".shrc", ".kshrc", ".cshrc", ".tcshrc", ".login", ".logout", ".zshrc", ".zprofile", ".zshenv", ".zlogin",
		".zlogout", ".xinitrc", ".xsession", ".xsessionrc", ".xprofile", ".pam_environment", ".vimrc", ".inputrc",
		".gitconfig", ".forward", ".rhosts", ".bash_history", ".zsh_history", ".sh_history"}
)

type auditWatch struct {
	path string
	perm uint32
	dir  bool
}

// auditWatches expands the watch lists against the file system.
func auditWatches(read, write []string) []auditWatch {
	var out []auditWatch
	seen := map[auditWatch]bool{}
	add := func(pats []string, perm uint32) {
		for _, p := range pats {
			for _, path := range expandWatch(p) {
				st, err := os.Stat(path)
				w := auditWatch{path: path, perm: perm, dir: err == nil && st.IsDir()}
				if err != nil {
					if _, perr := os.Stat(filepath.Dir(path)); perr != nil {
						continue
					}
				}
				if len(path) < 4096 && !seen[w] {
					seen[w] = true
					out = append(out, w)
				}
			}
		}
	}
	add(read, audPermRead)
	for _, f := range homeDotfiles {
		write = append(write[:len(write):len(write)], "/root/"+f, "/home/*/"+f)
	}
	add(write, audPermWrite|audPermAttr)
	return out
}

// expandWatch expands a single * directory component, keeping names that do not exist yet.
func expandWatch(p string) []string {
	i := strings.Index(p, "/*/")
	if i < 0 {
		return []string{p}
	}
	dirs, _ := filepath.Glob(p[:i] + "/*")
	var out []string
	for _, d := range dirs {
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			out = append(out, d+p[i+2:])
		}
	}
	return out
}

func (w auditWatch) rule() auditRule {
	field, key := uint32(audFieldWatch), "read"
	if w.dir {
		field = audFieldDir
	}
	if w.perm&audPermWrite != 0 {
		key = "write"
	}
	return auditRule{flags: audFilterExit, action: audAlways, fields: []auditField{
		{field: field, op: audOpEqual, str: w.path}, eq(audFieldPerm, w.perm), auditKey(key)}}
}

func (r auditRule) key() string {
	for _, f := range r.fields {
		if f.field == audFieldKey {
			return f.str
		}
	}
	return ""
}

type auditOptions struct {
	read, write []string
	decoys      *decoySet
	urgent      func(Sample)     // reflex.go: told at once of a decoy touch or tampering
	peer        func(int) string // pause.go: where a session was opened from
	pidFile     string           // which process the loaded "ignore the agent" rules name
}

// auditSource is a running audit subscription.
type auditSource struct {
	lost   func() (uint32, error) // the kernel's count of records it could not deliver
	closed chan struct{}          // closed once the rules are removed
}
