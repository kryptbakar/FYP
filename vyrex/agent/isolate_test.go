package main

// FR-RSP-06 / FR-RSP-08 unit tests, driving the isolator through a fake nft that keeps a
// ruleset in memory. The real-kernel test is scripts/lab/isolate-lab.sh (privileged container).

import (
	"errors"
	"net"
	"strings"
	"testing"
)

type fakeNft struct {
	ruleset  string // what `nft list ruleset` prints (other tables)
	isolated bool
	loaded   string // last script loaded with -f -
	failLoad bool
	noNft    bool
	tamper   bool // something else changes the firewall while isolated
}

func (f *fakeNft) run(stdin string, args ...string) (string, error) {
	a := strings.Join(args, " ")
	switch {
	case f.noNft:
		return "", errors.New("exec: nft not found")
	case a == "--version":
		return "nftables v1.0.9", nil
	case a == "list table inet "+isolateTable:
		if f.isolated {
			return "table inet " + isolateTable + " {}", nil
		}
		return "", errors.New("No such file or directory")
	case a == "-s list ruleset":
		out := f.ruleset
		if f.isolated {
			out += "\n" + f.loaded
		}
		return out, nil
	case a == "-f -":
		if f.failLoad {
			return "Error: syntax error", errors.New("exit 1")
		}
		f.loaded, f.isolated = stdin, true
		if f.tamper {
			f.ruleset += "\ntable ip other { }"
		}
		return "", nil
	case a == "delete table inet "+isolateTable:
		f.isolated = false
		return "", nil
	}
	return "", errors.New("unexpected nft " + a)
}

func newTestIsolator(t *testing.T, f *fakeNft) *isolator {
	return &isolator{
		nft: f.run, stateDir: t.TempDir(),
		endpoints: []string{"http://api.vyrex.local:8000", "https://10.0.0.5:8443/v1/telemetry"},
		lookup: func(h string) ([]net.IP, error) {
			if h == "api.vyrex.local" {
				return []net.IP{net.ParseIP("10.0.0.4")}, nil
			}
			return nil, errors.New("no such host")
		},
		resolv: func() string { return "nameserver 10.0.0.53\nsearch lab\n" },
	}
}

const hostRules = "table inet filter {\n  chain input { type filter hook input priority 0; policy accept; }\n}"

func TestIsolationScriptKeepsOnlyTheVyrexChannelsAndDNS(t *testing.T) {
	s := isolationScript(allowSet{V4: []string{"10.0.0.4", "10.0.0.5"}, Resolvers: []string{"10.0.0.53"}})
	for _, want := range []string{
		"table inet vyrex_isolate", "hook output priority -150; policy drop;", "hook input priority -150; policy drop;",
		`oif "lo" accept`, "ct state established,related accept", "ip daddr { 10.0.0.4, 10.0.0.5 } accept",
		"ip saddr { 10.0.0.4, 10.0.0.5 } accept", "ip daddr { 10.0.0.53 } udp dport 53 accept"} {
		if !strings.Contains(s, want) {
			t.Fatalf("script lacks %q:\n%s", want, s)
		}
	}
}

func TestIsolateThenReleaseRestoresTheRulesetExactly(t *testing.T) {
	f := &fakeNft{ruleset: hostRules}
	iso := newTestIsolator(t, f)
	ok, out := iso.Isolate(nil)
	if !ok || !f.isolated || !strings.Contains(out, "10.0.0.4") {
		t.Fatalf("isolate: ok=%v out=%q", ok, out)
	}
	if !strings.Contains(f.loaded, "10.0.0.5") {
		t.Fatal("the ingest address must stay reachable")
	}
	ok, out = iso.Release()
	if !ok || f.isolated || !strings.Contains(out, "restored exactly") {
		t.Fatalf("release: ok=%v out=%q", ok, out)
	}
}

func TestIsolateIsIdempotent(t *testing.T) {
	f := &fakeNft{ruleset: hostRules}
	iso := newTestIsolator(t, f)
	iso.Isolate(nil)
	ok, out := iso.Isolate(nil)
	if !ok || !strings.Contains(out, "already isolated") {
		t.Fatalf("second isolate: ok=%v out=%q", ok, out)
	}
}

func TestNoNftRefusesHonestly(t *testing.T) {
	ok, out := newTestIsolator(t, &fakeNft{noNft: true}).Isolate(nil)
	if ok || !strings.Contains(out, "needs nftables") {
		t.Fatalf("ok=%v out=%q", ok, out)
	}
}

func TestAnUnresolvableVyrexEndpointRefusesRatherThanCuttingTheAgentOff(t *testing.T) {
	iso := newTestIsolator(t, &fakeNft{ruleset: hostRules})
	iso.endpoints = []string{"http://unknown-host:8000"}
	ok, out := iso.Isolate(nil)
	if ok || !strings.Contains(out, "cannot resolve") {
		t.Fatalf("ok=%v out=%q", ok, out)
	}
}

func TestAFailedLoadIsNotReportedAsIsolation(t *testing.T) {
	ok, out := newTestIsolator(t, &fakeNft{ruleset: hostRules, failLoad: true}).Isolate(nil)
	if ok || !strings.Contains(out, "refused") {
		t.Fatalf("ok=%v out=%q", ok, out)
	}
}

func TestReleaseReportsARulesetThatChangedWhileIsolated(t *testing.T) {
	f := &fakeNft{ruleset: hostRules, tamper: true}
	iso := newTestIsolator(t, f)
	iso.Isolate(nil)
	ok, out := iso.Release()
	if ok || !strings.Contains(out, "differs") {
		t.Fatalf("a changed firewall must be reported, not called restored: ok=%v out=%q", ok, out)
	}
}

func TestExtraAllowedAddressesFromTheSignedParams(t *testing.T) {
	f := &fakeNft{ruleset: hostRules}
	iso := newTestIsolator(t, f)
	iso.Isolate(map[string]any{"allow": []any{"192.0.2.10", "198.51.100.0/24", "not-an-ip"}})
	if !strings.Contains(f.loaded, "192.0.2.10") || !strings.Contains(f.loaded, "198.51.100.0/24") || strings.Contains(f.loaded, "not-an-ip") {
		t.Fatalf("extra allow list handled wrongly:\n%s", f.loaded)
	}
}
