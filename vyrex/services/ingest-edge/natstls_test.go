package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
)

// Broker TLS (deploy/nats/nats.conf requires it). Before: the edge connected in plaintext,
// so its broker password and every telemetry message it forwarded crossed the network in
// clear (reproduced with tcpdump on a throwaway broker).

func TestProductionRefusesAPlaintextBrokerLink(t *testing.T) {
	strong := "a-real-random-token-of-plenty-length"
	cfg := config{agentToken: strong, natsURL: "tls://ingest-edge:Xk29fQ7w-random@nats:4222"}
	if insecureProductionConfig("production", cfg) == "" {
		t.Fatal("production accepted a broker connection with no CA to verify TLS against")
	}
	if insecureProductionConfig("development", cfg) != "" {
		t.Fatal("development must keep working")
	}
}

func writeTestCA(t *testing.T) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func applied(t *testing.T, cfg config) nats.Options {
	o := nats.GetDefaultOptions()
	for _, f := range natsOptions(cfg) {
		if err := f(&o); err != nil {
			t.Fatal(err)
		}
	}
	return o
}

func TestWithACATheEdgeRequiresAndVerifiesTLS(t *testing.T) {
	o := applied(t, config{natsCA: writeTestCA(t)})
	if !o.Secure || o.RootCAsCB == nil {
		t.Fatal("NATS_CA_FILE must make the connection TLS-only, verified against that CA")
	}
	if pool, err := o.RootCAsCB(); err != nil || pool == nil {
		t.Fatalf("the CA must load: %v", err)
	}
	if o.TLSConfig == nil || o.TLSConfig.InsecureSkipVerify || o.TLSConfig.MinVersion < tls.VersionTLS12 {
		t.Fatal("verification stays on, TLS 1.2 or newer")
	}
}

func TestAMissingCAFileFailsInsteadOfFallingBackToPlaintext(t *testing.T) {
	o := nats.GetDefaultOptions()
	var failed bool
	for _, f := range natsOptions(config{natsCA: "/nonexistent/ca.crt"}) {
		if f(&o) != nil {
			failed = true
		}
	}
	if !failed {
		t.Fatal("an unreadable CA must stop the connection, not be ignored")
	}
}
