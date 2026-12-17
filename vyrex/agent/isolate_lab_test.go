//go:build nftlab

package main

// Real-kernel test of FR-RSP-06 / FR-RSP-08, run by scripts/lab/isolate-lab.sh inside a
// privileged throwaway container (its own network namespace, so the host is never touched):
// after isolation three non-VYREX addresses are unreachable while the VYREX API still
// answers; after release the ruleset is byte-identical to before.

import (
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

var outsiders = []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"}

func reachable(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func apiUp(api string) bool {
	cl := http.Client{Timeout: 5 * time.Second}
	r, err := cl.Get(api + "/health")
	if err != nil {
		return false
	}
	r.Body.Close()
	return r.StatusCode == 200
}

func TestRealIsolationKeepsVyrexAndCutsEverythingElse(t *testing.T) {
	api := os.Getenv("LAB_API_URL")
	if api == "" {
		t.Skip("set LAB_API_URL")
	}
	iso := &isolator{nft: execNft, stateDir: t.TempDir(), endpoints: []string{api},
		lookup: net.LookupIP, resolv: func() string { b, _ := os.ReadFile("/etc/resolv.conf"); return string(b) }}
	before, _ := execNft("", "-s", "list", "ruleset")
	if !apiUp(api) {
		t.Fatal("the API must be reachable before isolating")
	}
	wasOpen := 0
	for _, a := range outsiders {
		if reachable(a) {
			wasOpen++
		}
	}
	t.Logf("before isolation: %d/%d outside addresses reachable", wasOpen, len(outsiders))

	ok, out := iso.Isolate(nil)
	t.Log(out)
	if !ok {
		t.Fatalf("isolate failed: %s", out)
	}
	for _, a := range outsiders {
		if reachable(a) {
			t.Errorf("%s is still reachable while isolated", a)
		}
	}
	if !apiUp(api) {
		t.Fatal("the VYREX API must stay reachable while isolated (the agent must still poll and report)")
	}

	ok, out = iso.Release()
	t.Log(out)
	if !ok || !strings.Contains(out, "restored exactly") {
		t.Fatalf("release: %s", out)
	}
	after, _ := execNft("", "-s", "list", "ruleset")
	if strings.TrimSpace(before) != strings.TrimSpace(after) {
		t.Fatalf("ruleset differs after release:\nBEFORE:\n%s\nAFTER:\n%s", before, after)
	}
	reopened := 0
	for _, a := range outsiders {
		if reachable(a) {
			reopened++
		}
	}
	if reopened != wasOpen {
		t.Fatalf("after release %d/%d outside addresses reachable, before %d", reopened, len(outsiders), wasOpen)
	}
}
