package main

// Host network isolation and its release (FR-RSP-06, FR-RSP-08).
//
// Design:
//   - Isolation is ONE dedicated nftables table, `inet vyrex_isolate`, loaded atomically
//     (`nft -f -`). Its input and output chains drop everything except loopback, replies on
//     established connections, the VYREX API and ingest addresses, and DNS to the host's own
//     resolvers (so the agent can still find the server). Base chains at priority -150 run
//     before ordinary filter chains; a drop anywhere on a hook is final, so isolation cannot be
//     undone by another table's accept, and other tables' drops still apply.
//   - The agent NEVER edits anyone else's rules. Release is therefore just deleting its own
//     table, and the host's earlier ruleset comes back exactly. That is verified, not assumed:
//     the full ruleset is snapshotted before isolating and compared after releasing (the fit
//     criterion "rule sets equal"). Listings are stateless (`nft -s`): packet counters change
//     with traffic and would make identical rules look different.
//   - No false success (review fix D1.7): after loading, the table must be listed back, or the
//     action reports failure. A host without nft refuses rather than pretending.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

const isolateTable = "vyrex_isolate"

// nftRunner runs nft with optional stdin; replaceable in tests.
type nftRunner func(stdin string, args ...string) (string, error)

func execNft(stdin string, args ...string) (string, error) {
	cmd := exec.Command("nft", args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// allowSet is what stays reachable while isolated.
type allowSet struct {
	V4, V6    []string // VYREX API + ingest (and any operator-given extra) addresses
	Resolvers []string // DNS servers from resolv.conf, port 53 only
}

// hostOf returns the host part of a URL ("https://api:8000/x" -> "api").
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// resolveAllow resolves the VYREX endpoints (and extra addresses/CIDRs) at isolation time.
func resolveAllow(endpoints []string, extra []string, lookup func(string) ([]net.IP, error), resolvConf string) (allowSet, error) {
	var a allowSet
	add := func(s string) {
		if ip := net.ParseIP(s); ip != nil {
			if ip.To4() != nil {
				a.V4 = append(a.V4, ip.String())
			} else {
				a.V6 = append(a.V6, ip.String())
			}
			return
		}
		if _, n, err := net.ParseCIDR(s); err == nil {
			if n.IP.To4() != nil {
				a.V4 = append(a.V4, n.String())
			} else {
				a.V6 = append(a.V6, n.String())
			}
		}
	}
	for _, ep := range endpoints {
		h := hostOf(ep)
		if h == "" {
			continue
		}
		if net.ParseIP(h) != nil {
			add(h)
			continue
		}
		ips, err := lookup(h)
		if err != nil || len(ips) == 0 {
			return a, fmt.Errorf("cannot resolve VYREX endpoint %q before isolating (%v): refusing, or the agent would cut itself off", h, err)
		}
		for _, ip := range ips {
			add(ip.String())
		}
	}
	for _, e := range extra {
		add(strings.TrimSpace(e))
	}
	for _, line := range strings.Split(resolvConf, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "nameserver" {
			if ip := net.ParseIP(f[1]); ip != nil && ip.To4() != nil {
				a.Resolvers = append(a.Resolvers, ip.String())
			}
		}
	}
	a.V4, a.V6, a.Resolvers = uniq(a.V4), uniq(a.V6), uniq(a.Resolvers)
	if len(a.V4)+len(a.V6) == 0 {
		return a, errors.New("no VYREX address to keep reachable: refusing to isolate")
	}
	return a, nil
}

func uniq(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

// isolationScript is the nft program for the allow set (pure, unit-tested).
func isolationScript(a allowSet) string {
	set := func(xs []string) string { return "{ " + strings.Join(xs, ", ") + " }" }
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", isolateTable)
	for _, dir := range []struct{ chain, hook, iface, addr string }{
		{"out", "output", "oif", "daddr"}, {"in", "input", "iif", "saddr"}} {
		fmt.Fprintf(&b, "  chain %s {\n    type filter hook %s priority -150; policy drop;\n", dir.chain, dir.hook)
		fmt.Fprintf(&b, "    %s \"lo\" accept\n    ct state established,related accept\n", dir.iface)
		if len(a.V4) > 0 {
			fmt.Fprintf(&b, "    ip %s %s accept\n", dir.addr, set(a.V4))
		}
		if len(a.V6) > 0 {
			fmt.Fprintf(&b, "    ip6 %s %s accept\n", dir.addr, set(a.V6))
		}
		if dir.chain == "out" && len(a.Resolvers) > 0 {
			fmt.Fprintf(&b, "    ip daddr %s udp dport 53 accept\n    ip daddr %s tcp dport 53 accept\n", set(a.Resolvers), set(a.Resolvers))
		}
		b.WriteString("  }\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func rulesetDigest(rs string) string {
	h := sha256.Sum256([]byte(strings.TrimSpace(withoutBlockTable(rs))))
	return hex.EncodeToString(h[:])
}

// isolator holds what isolation needs; built from the Responder's config.
type isolator struct {
	nft       nftRunner
	stateDir  string
	endpoints []string
	lookup    func(string) ([]net.IP, error)
	resolv    func() string
}

func (r *Responder) newIsolator() *isolator {
	return &isolator{
		nft:       execNft,
		stateDir:  r.cfg.StateDir,
		endpoints: []string{r.cfg.APIURL, r.cfg.IngestURL},
		lookup:    net.LookupIP,
		resolv: func() string {
			b, _ := os.ReadFile("/etc/resolv.conf")
			return string(b)
		},
	}
}

func (iso *isolator) snapshotPath() string { return filepath.Join(iso.stateDir, "pre-isolation.nft") }

func (iso *isolator) isolated() bool {
	_, err := iso.nft("", "list", "table", "inet", isolateTable)
	return err == nil
}

// Isolate blocks all traffic but the VYREX channels. Idempotent.
func (iso *isolator) Isolate(params map[string]any) (bool, string) {
	if _, err := iso.nft("", "--version"); err != nil {
		return false, "network_isolate needs nftables (nft) on this host; it is not available: refusing rather than reporting a false success"
	}
	if iso.isolated() {
		return true, "already isolated (table inet " + isolateTable + " present); nothing changed"
	}
	var extra []string
	if raw, ok := params["allow"].([]any); ok {
		for _, x := range raw {
			if s, ok := x.(string); ok {
				extra = append(extra, s)
			}
		}
	}
	allow, err := resolveAllow(iso.endpoints, extra, iso.lookup, iso.resolv())
	if err != nil {
		return false, err.Error()
	}
	before, err := iso.nft("", "-s", "list", "ruleset")
	if err != nil {
		return false, "could not read the current ruleset before isolating: " + err.Error()
	}
	if err := os.MkdirAll(iso.stateDir, 0o700); err != nil {
		return false, "state dir: " + err.Error()
	}
	if err := os.WriteFile(iso.snapshotPath(), []byte(before), 0o600); err != nil {
		return false, "could not save the pre-isolation ruleset (needed to verify release): " + err.Error()
	}
	if out, err := iso.nft(isolationScript(allow), "-f", "-"); err != nil {
		return false, "nft refused the isolation table: " + strings.TrimSpace(out)
	}
	if !iso.isolated() {
		return false, "isolation table not present after loading it: NOT isolated"
	}
	return true, fmt.Sprintf("isolated: only loopback, established replies, DNS to %v and VYREX at %v %v remain reachable (pre-isolation ruleset sha256 %s)",
		allow.Resolvers, allow.V4, allow.V6, rulesetDigest(before)[:16])
}

// Release removes the isolation table and verifies the ruleset equals the pre-isolation one.
func (iso *isolator) Release() (bool, string) {
	if !iso.isolated() {
		return true, "not isolated; nothing to release"
	}
	if out, err := iso.nft("", "delete", "table", "inet", isolateTable); err != nil {
		return false, "could not remove the isolation table: " + strings.TrimSpace(out)
	}
	after, err := iso.nft("", "-s", "list", "ruleset")
	if err != nil {
		return false, "released, but could not read the ruleset to verify it: " + err.Error()
	}
	before, err := os.ReadFile(iso.snapshotPath())
	if err != nil {
		return true, "released (isolation table removed); no pre-isolation snapshot to compare against"
	}
	if rulesetDigest(string(before)) != rulesetDigest(after) {
		return false, "released, but the ruleset differs from before isolation (something else changed the firewall meanwhile): review it"
	}
	_ = os.Remove(iso.snapshotPath())
	return true, "released: ruleset restored exactly (sha256 " + rulesetDigest(after)[:16] + ")"
}
