package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t *testing.T, cn string) testCA {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return testCA{c, k}
}

func (ca testCA) leaf(t *testing.T, cn string, serial int64) *x509.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func (ca testCA) crl(t *testing.T, n int64, next time.Time, serials ...int64) []byte {
	var entries []x509.RevocationListEntry
	for _, s := range serials {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: time.Now()})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(n),
		ThisUpdate: time.Now().Add(-2 * time.Hour), NextUpdate: next, RevokedCertificateEntries: entries}, ca.cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

func write(t *testing.T, path string, b []byte, mt time.Time) {
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(path, mt, mt) // distinct mtimes even within one clock tick
}

// One server, never restarted: the request after the CRL changes is the one refused.
func TestRevokedAgentIsRefusedOnItsNextRequestWithoutRestart(t *testing.T) {
	dir := t.TempDir()
	ca, other := newCA(t, "agent-ca"), newCA(t, "someone-else")
	caPath, crlPath := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "agents.crl")
	write(t, caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}), time.Now())
	victim, bystander := ca.leaf(t, "agent-007", 7), ca.leaf(t, "agent-008", 8)
	sch, err := compileSchema()
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := &server{js: &fakeJS{}, schema: sch, log: log, limek: newRateLimiter(0, 0),
		revoke: newRevocations(crlPath, caPath, log)}
	send := func(c *x509.Certificate) int {
		body := strings.Replace(envelope(1), `"agent-001"`, `"`+c.Subject.CommonName+`"`, 1)
		req := httptest.NewRequest(http.MethodPost, "/v1/telemetry", strings.NewReader("["+body+"]"))
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}}
		rec := httptest.NewRecorder()
		s.handleTelemetry(rec, req)
		return rec.Code
	}
	t0 := time.Now().Add(-time.Hour)

	if got := send(victim); got != http.StatusUnauthorized {
		t.Fatalf("no CRL loaded yet must fail closed, got %d", got)
	}
	write(t, crlPath, ca.crl(t, 1, time.Now().Add(time.Hour)), t0)
	if got := send(victim); got != http.StatusOK {
		t.Fatalf("empty CRL: want 200, got %d", got)
	}
	write(t, crlPath, ca.crl(t, 2, time.Now().Add(time.Hour), 7), t0.Add(time.Minute))
	if got := send(victim); got != http.StatusUnauthorized {
		t.Fatalf("revoked agent's next request: want 401, got %d", got)
	}
	if got := send(bystander); got != http.StatusOK {
		t.Fatalf("another agent is unaffected: want 200, got %d", got)
	}
	// A CRL signed by another CA is ignored; the last good list stays in force.
	write(t, crlPath, other.crl(t, 3, time.Now().Add(time.Hour)), t0.Add(2*time.Minute))
	if got := send(victim); got != http.StatusUnauthorized {
		t.Fatalf("a forged CRL must not un-revoke: got %d", got)
	}
	write(t, crlPath, []byte("garbage"), t0.Add(3*time.Minute))
	if got := send(victim); got != http.StatusUnauthorized {
		t.Fatalf("a corrupt CRL must not un-revoke: got %d", got)
	}
	// An expired CRL still applies its list.
	write(t, crlPath, ca.crl(t, 4, time.Now().Add(-time.Minute), 7), t0.Add(4*time.Minute))
	if send(victim) != http.StatusUnauthorized || send(bystander) != http.StatusOK {
		t.Fatal("an expired CRL must still apply")
	}
}

func TestNoCRLConfiguredChecksNothing(t *testing.T) {
	var rv *revocations = newRevocations("", "", nil)
	if err := rv.check(&x509.Certificate{SerialNumber: big.NewInt(1)}); err != nil {
		t.Fatal(err)
	}
}
