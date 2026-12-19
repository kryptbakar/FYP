package main

import (
	"encoding/hex"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Parsing of Linux Audit records (the text the kernel sends in NETLINK_AUDIT messages). No
// I/O here, so it is tested on any platform; audit_linux.go owns the socket.

// Audit record types this collector uses (include/uapi/linux/audit.h, libaudit.h).
const (
	audSyscall  = 1300
	audPath     = 1302
	audSockaddr = 1306
	audCwd      = 1307
	audExecve   = 1309
	audEOE      = 1320
	audProctl   = 1327
)

// Records that stand alone (no SYSCALL group needed): type -> (name, action). User-space
// daemons send the 11xx ones through PAM and libaudit: sshd, sudo, login, useradd, systemd.
var auditUserTypes = map[uint16][2]string{
	1100: {"USER_AUTH", "auth"}, 1101: {"USER_ACCT", "auth"},
	1102: {"USER_MGMT", "account"}, 1105: {"USER_START", "session"},
	1108: {"USER_CHAUTHTOK", "account"}, 1112: {"USER_LOGIN", "login"},
	1114: {"ADD_USER", "account"}, 1115: {"DEL_USER", "account"},
	1116: {"ADD_GROUP", "account"}, 1117: {"DEL_GROUP", "account"},
	1123: {"USER_CMD", "sudo"}, 1130: {"SERVICE_START", "service"}, 1131: {"SERVICE_STOP", "service"},
	1305: {"CONFIG_CHANGE", "audit_config"}, 1325: {"NETFILTER_CFG", "netfilter"},
	1334: {"BPF", "bpf"}, 1700: {"ANOM_PROMISCUOUS", "promiscuous"}, 1701: {"ANOM_ABEND", "crash"},
}

type auditRecord struct {
	typ    uint16
	at     time.Time
	serial uint64
	fields map[string]string
}

// parseAuditRecord reads "audit(1766170000.123:456): k=v k="v" msg='k=v ...'".
func parseAuditRecord(typ uint16, text string) (auditRecord, bool) {
	r := auditRecord{typ: typ}
	i := strings.Index(text, "audit(")
	if i < 0 {
		return r, false
	}
	rest := text[i+6:]
	j := strings.Index(rest, ")")
	if j < 0 {
		return r, false
	}
	stamp, serial, ok := strings.Cut(rest[:j], ":")
	if !ok {
		return r, false
	}
	sec, ms, _ := strings.Cut(stamp, ".")
	s, err1 := strconv.ParseInt(sec, 10, 64)
	n, err2 := strconv.ParseUint(serial, 10, 64)
	if err1 != nil || err2 != nil {
		return r, false
	}
	m, _ := strconv.ParseInt(ms, 10, 64)
	r.at, r.serial = time.UnixMilli(s*1000+m), n
	r.fields = parseAuditFields(strings.TrimPrefix(rest[j+1:], ":"))
	return r, true
}

// parseAuditFields splits key=value pairs. Values are bare, "quoted", or (msg='...') a nested
// list, which is flattened into the same map. Quoted values keep a leading `"` marker removed
// and are stored as given; bare values that the kernel hex-encodes are decoded on use.
func parseAuditFields(s string) map[string]string {
	out := map[string]string{}
	for len(s) > 0 {
		s = strings.TrimLeft(s, " \n\x1d\x00")
		eq := strings.IndexByte(s, '=')
		if eq < 0 {
			break
		}
		key := s[:eq]
		if sp := strings.LastIndexAny(key, " \x1d"); sp >= 0 {
			key = key[sp+1:]
		}
		s = s[eq+1:]
		var val string
		switch {
		case strings.HasPrefix(s, `"`):
			end := strings.IndexByte(s[1:], '"')
			if end < 0 {
				val, s = s[1:], ""
			} else {
				val, s = s[1:1+end], s[end+2:]
			}
			out[key] = `"` + val // marked: quoted, so never hex
			continue
		case strings.HasPrefix(s, "'"):
			end := strings.LastIndexByte(s, '\'')
			if end <= 0 {
				end = len(s)
			}
			for k, v := range parseAuditFields(s[1:end]) {
				if _, dup := out[k]; !dup || k == "exe" || k == "op" || k == "res" {
					out[k] = v
				}
			}
			if end >= len(s) {
				s = ""
			} else {
				s = s[end+1:]
			}
			continue
		default:
			end := strings.IndexAny(s, " \n\x1d\x00")
			if end < 0 {
				val, s = s, ""
			} else {
				val, s = s[:end], s[end:]
			}
		}
		out[key] = val
	}
	return out
}

// str returns a string field: quoted as is, else hex-decoded if it is hex ("(null)" -> "").
func (r auditRecord) str(k string) string { return auditString(r.fields[k]) }

func auditString(v string) string {
	if strings.HasPrefix(v, `"`) {
		return v[1:]
	}
	if v == "(null)" || v == "?" {
		return ""
	}
	if len(v) >= 2 && len(v)%2 == 0 {
		if b, err := hex.DecodeString(v); err == nil {
			return strings.TrimRight(string(b), "\x00")
		}
	}
	return v
}

func (r auditRecord) num(k string) int {
	n, err := strconv.ParseInt(strings.TrimPrefix(r.fields[k], `"`), 10, 64)
	if err != nil {
		return -1
	}
	return int(n)
}

// auditArgv joins the a0..an of one or more EXECVE records of an event. A long argument
// arrives in pieces as aN[0], aN[1], ...
func auditArgv(recs []auditRecord) []string {
	merged, argc := map[string]string{}, 0
	for _, r := range recs {
		if r.typ != audExecve {
			continue
		}
		if n := r.num("argc"); n > argc {
			argc = n
		}
		for k, v := range r.fields {
			merged[k] = v
		}
	}
	if argc > 4096 {
		argc = 4096
	}
	out := make([]string, 0, argc)
	for i := 0; i < argc; i++ {
		k := "a" + strconv.Itoa(i)
		if v, ok := merged[k]; ok {
			out = append(out, auditString(v))
			continue
		}
		var sb strings.Builder
		for p := 0; ; p++ {
			v, ok := merged[k+"["+strconv.Itoa(p)+"]"]
			if !ok {
				break
			}
			sb.WriteString(auditString(v))
		}
		if sb.Len() == 0 {
			break // truncated by the kernel
		}
		out = append(out, sb.String())
	}
	return out
}

// parseSockaddr decodes a SOCKADDR record's saddr: the peer (or local) address of an IPv4 or
// IPv6 socket. ok is false for other families (unix sockets, netlink).
func parseSockaddr(h string) (ip string, port int, ok bool) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) < 8 {
		return "", 0, false
	}
	port = int(b[2])<<8 | int(b[3])
	switch int(b[0]) | int(b[1])<<8 { // sa_family is host-endian; both supported arches are little-endian
	case 2:
		return net.IP(b[4:8]).String(), port, true
	case 10:
		if len(b) < 24 {
			return "", 0, false
		}
		return net.IP(b[8:24]).String(), port, true
	}
	return "", 0, false
}

type auditPathItem struct{ path, nametype string }

// auditPaths lists the files an event touched (not their parent directories), absolute.
func auditPaths(recs []auditRecord) []auditPathItem {
	cwd := ""
	for _, r := range recs {
		if r.typ == audCwd {
			cwd = r.str("cwd")
		}
	}
	var out []auditPathItem
	for _, r := range recs {
		if r.typ != audPath || r.fields["nametype"] == "PARENT" {
			continue
		}
		p := r.str("name")
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = filepath.Join(cwd, p)
		} else {
			p = filepath.Clean(p)
		}
		out = append(out, auditPathItem{p, r.fields["nametype"]})
	}
	return out
}
