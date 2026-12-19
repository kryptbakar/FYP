//go:build nftlab

package main

// Real-kernel test of FR-RSP-06 / FR-RSP-08, run by scripts/lab/isolate-lab.sh. Two containers
// on a private Docker network:
//   labserver  TestLabServer: stands in for the API command channel (HTTP) and the ingest edge
//              (mutual TLS), signs commands the way the API does and counts what arrives.
//   agent      TestRealIsolation...: privileged, in its own network namespace. It runs the
//              agent's own Responder.poll and Shipper.post, so "the agent still polls and
//              reports" is the production code path and not a health check.
// The isolate and release commands both arrive as signed commands over the wire; the release
// is fetched WHILE the host is isolated.

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var outsiders = []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"}

type labState struct {
	Polls     int               `json:"polls"`
	Telemetry int               `json:"telemetry"`
	Results   map[string]string `json:"results"`
}

func writePEM(t *testing.T, path, kind string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLabServer(t *testing.T) {
	dir := os.Getenv("LAB_SERVER_DIR")
	if dir == "" {
		t.Skip("set LAB_SERVER_DIR")
	}
	newCert := func(cn string, serial int64, parent *x509.Certificate, pkey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			DNSNames: []string{cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
		if parent == nil {
			c.IsCA, c.BasicConstraintsValid, c.KeyUsage = true, true, x509.KeyUsageCertSign
			parent, pkey = c, key
		}
		der, err := x509.CreateCertificate(rand.Reader, c, parent, &key.PublicKey, pkey)
		if err != nil {
			t.Fatal(err)
		}
		k, _ := x509.MarshalECPrivateKey(key)
		writePEM(t, filepath.Join(dir, cn+".crt"), "CERTIFICATE", der)
		writePEM(t, filepath.Join(dir, cn+".key"), "EC PRIVATE KEY", k)
		out, _ := x509.ParseCertificate(der)
		return out, key
	}
	ca, caKey := newCert("ca", 1, nil, nil)
	newCert("labserver", 2, ca, caKey)
	newCert("lab-agent", 3, ca, caKey)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	_ = os.WriteFile(filepath.Join(dir, "cmd.pub.b64"), []byte(pubB64), 0o600)

	var mu sync.Mutex
	st := labState{Results: map[string]string{}}
	var queue []command
	next := 1
	api := http.NewServeMux()
	api.HandleFunc("POST /lab/queue/{type}", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		p, _ := json.Marshal(commandPayload{ActionID: next, AgentID: "lab-agent", ActionType: r.PathValue("type"),
			Params: map[string]any{}, Nonce: fmt.Sprintf("n-%d", next), IssuedAt: time.Now().UTC().Format(time.RFC3339Nano)})
		queue = append(queue, command{ID: next, SignedPayload: string(p),
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, p)), SigningPubkey: pubB64})
		next++
	})
	api.HandleFunc("GET /v1/agents/lab-agent/commands", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		st.Polls++
		out := queue
		if out == nil {
			out = []command{}
		}
		queue = nil
		_ = json.NewEncoder(w).Encode(out)
	})
	api.HandleFunc("POST /v1/commands/{id}/result", func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		mu.Lock()
		defer mu.Unlock()
		st.Results[r.PathValue("id")] = b["status"]
	})
	api.HandleFunc("GET /lab/state", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_ = json.NewEncoder(w).Encode(st)
	})
	ingest := http.NewServeMux()
	ingest.HandleFunc("POST /v1/telemetry", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		defer mu.Unlock()
		st.Telemetry++
	})
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	edge := &http.Server{Addr: ":8443", Handler: ingest,
		TLSConfig: &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}}
	go func() {
		t.Error(edge.ListenAndServeTLS(filepath.Join(dir, "labserver.crt"), filepath.Join(dir, "labserver.key")))
	}()
	_ = os.WriteFile(filepath.Join(dir, "ready"), nil, 0o600)
	t.Fatal(http.ListenAndServe(":8000", api)) // runs until the script stops the container
}

func reachable(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func countReachable() int {
	n := make(chan bool, len(outsiders))
	for _, a := range outsiders {
		go func() { n <- reachable(a) }()
	}
	open := 0
	for range outsiders {
		if <-n {
			open++
		}
	}
	return open
}

func TestRealIsolationKeepsVyrexAndCutsEverythingElse(t *testing.T) {
	dir := os.Getenv("LAB_AGENT_DIR")
	if dir == "" {
		t.Skip("set LAB_AGENT_DIR")
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := Config{AgentID: "lab-agent", APIURL: "http://labserver:8000", APIToken: "lab",
		IngestURL: "https://labserver:8443/v1/telemetry", StateDir: t.TempDir(),
		ServerPubKey: filepath.Join(dir, "cmd.pub.b64"), CACert: filepath.Join(dir, "ca.crt"),
		ClientCert: filepath.Join(dir, "lab-agent.crt"), ClientKey: filepath.Join(dir, "lab-agent.key"),
		CommandTTL: 15 * time.Minute, CommandSkew: time.Minute, BatchSize: 1, FlushEvery: time.Second}
	r, err := newResponder(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newShipper(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	// New TCP connections only: a kept-alive one would pass as "established" and prove nothing.
	r.client.Transport = &http.Transport{DisableKeepAlives: true}
	s.client.Transport.(*http.Transport).DisableKeepAlives = true
	state := func() (st labState) {
		t.Helper()
		resp, err := r.client.Get(cfg.APIURL + "/lab/state")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_ = json.NewDecoder(resp.Body).Decode(&st)
		return st
	}
	queue := func(kind string) {
		t.Helper()
		resp, err := r.client.Post(cfg.APIURL+"/lab/queue/"+kind, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}

	before, _ := execNft("", "-s", "list", "ruleset")
	if n := countReachable(); n != len(outsiders) {
		t.Fatalf("control: only %d/%d outside addresses reachable before isolation, so cutting them would prove nothing", n, len(outsiders))
	}
	t.Logf("before isolation: %d/%d non-VYREX addresses reachable", len(outsiders), len(outsiders))

	queue("network_isolate")
	r.poll(context.Background())
	if got := state().Results["1"]; got != "completed" {
		t.Fatalf("network_isolate reported %q", got)
	}
	if n := countReachable(); n != 0 {
		t.Errorf("%d outside addresses still reachable while isolated", n)
	} else {
		t.Logf("while isolated: 0/%d non-VYREX addresses reachable", len(outsiders))
	}

	a := state()
	if err := s.post([]byte(`[]`)); err != nil {
		t.Errorf("telemetry POST over mutual TLS failed while isolated: %v", err)
	}
	queue("network_release")
	r.poll(context.Background())
	b := state()
	if b.Polls != a.Polls+1 || b.Telemetry != a.Telemetry+1 {
		t.Errorf("while isolated the server saw polls %d -> %d, telemetry %d -> %d", a.Polls, b.Polls, a.Telemetry, b.Telemetry)
	}
	t.Logf("while isolated: 1 telemetry POST (mutual TLS) accepted, 1 command poll answered")
	if b.Results["2"] != "completed" {
		t.Fatalf("network_release, fetched while isolated, reported %q", b.Results["2"])
	}
	after, _ := execNft("", "-s", "list", "ruleset")
	if strings.TrimSpace(before) != strings.TrimSpace(after) {
		t.Fatalf("ruleset differs after release:\nBEFORE:\n%s\nAFTER:\n%s", before, after)
	}
	t.Logf("after release: ruleset byte-identical (%d bytes)", len(after))
	if n := countReachable(); n != len(outsiders) {
		t.Fatalf("after release only %d/%d outside addresses reachable", n, len(outsiders))
	}
}
