package main

// FR-SEC-07 (b): agent certificate revocation on the telemetry channel.
//
// mTLS proves a client certificate was issued by the agent CA, not that it is still wanted:
// a decommissioned or stolen agent's certificate kept shipping telemetry until it expired.
// INGEST_CRL_FILE names an X.509 CRL issued by the same CA (`openssl ca -gencrl`, PEM or
// DER). It is checked on EVERY request and re-read whenever the file changes, so a revoked
// agent is refused on its next request with no restart (the CRL is a mounted Secret/ConfigMap
// in K3s; the kubelet refreshes it in place).
//
// Failure policy: a CRL whose signature does not verify against the client CA, or that cannot
// be parsed, is rejected. If none has ever loaded, every request is refused (fail closed: a
// configured revocation check that silently does nothing is worse than none). After one good
// load, a later bad file keeps the last good list and logs an error, so a botched update does
// not take the whole fleet offline. An expired CRL (past NextUpdate) still applies its list
// and logs a warning once per file version.

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

type revocations struct {
	path, caPath string
	log          *slog.Logger
	now          func() time.Time

	mu      sync.Mutex
	modTime time.Time
	size    int64
	serials map[string]bool
	loaded  bool
	lastErr error
}

func newRevocations(path, caPath string, log *slog.Logger) *revocations {
	if path == "" {
		return nil
	}
	return &revocations{path: path, caPath: caPath, log: log, now: time.Now}
}

func parseCRL(raw []byte) (*x509.RevocationList, error) {
	if b, _ := pem.Decode(raw); b != nil {
		raw = b.Bytes
	}
	return x509.ParseRevocationList(raw)
}

func (rv *revocations) refresh() {
	st, err := os.Stat(rv.path)
	if err != nil {
		rv.fail(fmt.Errorf("revocation list %s: %w", rv.path, err))
		return
	}
	if rv.loaded && st.ModTime().Equal(rv.modTime) && st.Size() == rv.size {
		return
	}
	raw, err := os.ReadFile(rv.path)
	if err != nil {
		rv.fail(err)
		return
	}
	crl, err := parseCRL(raw)
	if err != nil {
		rv.fail(fmt.Errorf("revocation list %s does not parse: %w", rv.path, err))
		return
	}
	caRaw, err := os.ReadFile(rv.caPath)
	if err != nil {
		rv.fail(fmt.Errorf("client CA %s: %w", rv.caPath, err))
		return
	}
	var ca *x509.Certificate
	for rest := caRaw; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil && crl.CheckSignatureFrom(c) == nil {
			ca = c
			break
		}
	}
	if ca == nil {
		rv.fail(errors.New("revocation list is not signed by the client CA: ignored"))
		return
	}
	set := make(map[string]bool, len(crl.RevokedCertificateEntries))
	for _, e := range crl.RevokedCertificateEntries {
		set[e.SerialNumber.String()] = true
	}
	if !crl.NextUpdate.IsZero() && rv.now().After(crl.NextUpdate) {
		rv.log.Warn("revocation list is past its NextUpdate; still applying it - issue a new one",
			"next_update", crl.NextUpdate, "revoked", len(set))
	}
	rv.serials, rv.loaded, rv.lastErr = set, true, nil
	rv.modTime, rv.size = st.ModTime(), st.Size()
	rv.log.Info("revocation list loaded", "revoked", len(set), "issued", crl.ThisUpdate)
}

func (rv *revocations) fail(err error) {
	if rv.lastErr == nil || rv.lastErr.Error() != err.Error() {
		rv.log.Error("revocation list not (re)loaded", "err", err, "keeping_last_good", rv.loaded)
	}
	rv.lastErr = err
}

// check returns an error when the certificate is revoked, or when no revocation list has
// ever loaded (fail closed).
func (rv *revocations) check(cert *x509.Certificate) error {
	if rv == nil {
		return nil
	}
	rv.mu.Lock()
	defer rv.mu.Unlock()
	rv.refresh()
	if !rv.loaded {
		return errors.New("certificate revocation list unavailable: refusing")
	}
	if rv.serials[cert.SerialNumber.String()] {
		return fmt.Errorf("client certificate %q (serial %s) is revoked", cert.Subject.CommonName, cert.SerialNumber)
	}
	return nil
}
