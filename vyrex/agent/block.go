package main

// ip_block and ip_unblock: this host stops talking to one address, for a limited time.
//
// This is the first of the two actions VYREX may take without waiting for a person
// (docs/AUTONOMOUS-DEFENSE.md), so it is built to be harmless when it is wrong:
//   - it always ends. Every address carries a timeout that the KERNEL counts down, so a block
//     ends on time even if the agent, the server or the network is gone;
//   - it covers one address, never a range;
//   - the agent refuses addresses the host needs (guard below), whatever the server signed: a
//     classic abuse of automatic blocking is to make it cut off something important;
//   - it lives in its own nftables table, like isolation. The table is replaced as a whole from
//     the agent's own record on every change and removed with the last block, so nobody else's
//     rules are touched and a table that was tampered with is put right.

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	blockTable      = "vyrex_block"
	maxTimedMinutes = 24 * 60
	maxBlocks       = 256
)

type blocker struct {
	nft   nftRunner
	guard func(net.IP) (string, error) // why this address must stay reachable, "" if it need not
}

func (r *Responder) newBlocker() *blocker {
	iso := r.newIsolator()
	return &blocker{nft: execNft, guard: func(ip net.IP) (string, error) {
		allow, err := resolveAllow(iso.endpoints, nil, iso.lookup, iso.resolv())
		if err != nil {
			return "", err
		}
		route, _ := os.ReadFile("/proc/net/route")
		addrs, _ := net.InterfaceAddrs()
		return neededAddress(ip, allow, addrs, gateways(string(route)), r.cfg.NeverBlock), nil
	}}
}

// neededAddress says why blocking ip would hurt this host, or "" when it would not.
func neededAddress(ip net.IP, allow allowSet, own []net.Addr, gws []net.IP, never []string) string {
	switch {
	case ip.IsUnspecified() || ip.Equal(net.IPv4bcast):
		return "it is not the address of one host"
	case ip.IsLoopback():
		return "it is this host itself (loopback)"
	case ip.IsMulticast():
		return "it is a multicast address"
	case ip.IsLinkLocalUnicast():
		return "it is a link-local address"
	}
	for _, a := range own {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return "it is this host's own address"
		}
	}
	for _, g := range gws {
		if g.Equal(ip) {
			return "it is this host's default gateway"
		}
	}
	for _, list := range []struct {
		why   string
		addrs []string
	}{{"it is the VYREX server", append(append([]string{}, allow.V4...), allow.V6...)},
		{"it is this host's DNS server", allow.Resolvers}, {"it is on this host's never-block list", never}} {
		for _, s := range list.addrs {
			if within(ip, s) {
				return list.why
			}
		}
	}
	return ""
}

func within(ip net.IP, s string) bool {
	s = strings.TrimSpace(s)
	if one := net.ParseIP(s); one != nil {
		return one.Equal(ip)
	}
	_, n, err := net.ParseCIDR(s)
	return err == nil && n.Contains(ip)
}

// gateways reads the default routes from /proc/net/route (little-endian hex).
func gateways(route string) []net.IP {
	var out []net.IP
	for _, line := range strings.Split(route, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[1] != "00000000" || f[2] == "00000000" {
			continue
		}
		if a, ok := procAddr(f[2] + ":0"); ok {
			out = append(out, net.IP(a.Addr().AsSlice()))
		}
	}
	return out
}

// blockAddress is the one address a command names. Ranges are refused.
func blockAddress(params map[string]any) (net.IP, string) {
	s, _ := params["address"].(string)
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return nil, fmt.Sprintf("invalid 'address' param %q: one IP address is needed, not a range or a name", s)
	}
	return ip, ""
}

// timedMinutes is how long a timed action lasts. There is no way to ask for "for ever".
func timedMinutes(params map[string]any) (time.Duration, string) {
	m, ok := params["minutes"].(float64)
	if !ok || m < 1 || m > maxTimedMinutes {
		return 0, fmt.Sprintf("invalid 'minutes' param: 1 to %d", maxTimedMinutes)
	}
	return time.Duration(m) * time.Minute, ""
}

// blockScript is the whole table for these addresses (address -> when it ends). "table x;
// delete table x" first makes the replacement work, in one transaction, whether or not the
// table exists.
func blockScript(active map[string]time.Time, now time.Time) string {
	elems := map[bool][]string{}
	for a, until := range active {
		left := int(until.Sub(now).Round(time.Second) / time.Second)
		if ip := net.ParseIP(a); ip != nil && left > 0 {
			v4 := ip.To4() != nil
			elems[v4] = append(elems[v4], fmt.Sprintf("%s timeout %ds", ip, left))
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\n", blockTable, blockTable)
	if len(elems) == 0 {
		return b.String()
	}
	fmt.Fprintf(&b, "table inet %s {\n", blockTable)
	for _, s := range []struct {
		name, typ string
		v4        bool
	}{{"v4", "ipv4_addr", true}, {"v6", "ipv6_addr", false}} {
		fmt.Fprintf(&b, "  set %s {\n    type %s; flags timeout;\n", s.name, s.typ)
		if e := elems[s.v4]; len(e) > 0 {
			sort.Strings(e)
			fmt.Fprintf(&b, "    elements = { %s }\n", strings.Join(e, ", "))
		}
		b.WriteString("  }\n")
	}
	for _, c := range []struct{ name, dirs string }{{"input", "saddr"}, {"output", "daddr"}, {"forward", "saddr daddr"}} {
		// No exception for established connections: a session that is already open ends too.
		fmt.Fprintf(&b, "  chain %s {\n    type filter hook %s priority -150; policy accept;\n", c.name, c.name)
		for _, d := range strings.Fields(c.dirs) {
			fmt.Fprintf(&b, "    ip %s @v4 drop\n    ip6 %s @v6 drop\n", d, d)
		}
		b.WriteString("  }\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// apply makes the kernel match the record, and reads the table back before anyone says "blocked".
func (b *blocker) apply(active map[string]time.Time, now time.Time) error {
	if _, err := b.nft("", "--version"); err != nil {
		return errors.New("ip_block needs nftables (nft) on this host; it is not available")
	}
	if out, err := b.nft(blockScript(active, now), "-f", "-"); err != nil {
		return errors.New("nft refused the block table: " + strings.TrimSpace(out))
	}
	out, err := b.nft("", "list", "table", "inet", blockTable)
	if len(active) == 0 {
		if err == nil {
			return errors.New("the block table is still there after removing it")
		}
		return nil
	}
	if err != nil || !strings.Contains(out, "@v4 drop") {
		return errors.New("the block table is not present after loading it: NOT blocked")
	}
	for a := range active {
		if !strings.Contains(out, a) {
			return errors.New(a + " is not in the table after loading it: NOT blocked")
		}
	}
	return nil
}

// withoutBlockTable drops VYREX's own block table from a ruleset listing. Blocks come and go by
// themselves, so isolation's "the firewall is exactly as before" check must not see them.
func withoutBlockTable(ruleset string) string {
	var out []string
	inside := false
	for _, line := range strings.Split(ruleset, "\n") {
		switch {
		case strings.HasPrefix(line, "table inet "+blockTable+" {"):
			inside = !strings.HasSuffix(strings.TrimSpace(line), "}")
		case inside:
			inside = line != "}"
		default:
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}
