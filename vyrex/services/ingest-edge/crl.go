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
// CA rollover (FR-SEC-07 a): the client-CA file may hold several CAs (old and new) and this
// file one CRL per CA, concatenated PEM. Revocations are kept PER ISSUER: serial numbers are
// unique only within one CA, so keying by serial alone refused an innocent certificate from the
// other CA with the same serial. A certificate whose issuer has no CRL in the file is refused,
// for the same fail-closed reason as below: before this, adding a second CA without its CRL
// silently exempted every certificate it issued from revocation.
//
// An issuer is a CA KEY, not a CA name: a rollover often keeps the CA's name and changes its
// key. Keyed by name (before 2026-12-19), the new CA's certificates counted as covered by the
// old CA's CRL and were checked against the wrong serials. Each CRL's set is keyed by the key
// that signed it, and a request's certificate is matched to the CA whose key verifies it.
//
// Failure policy: a file with a CRL whose signature does not verify against a client CA, or
// that cannot be parsed, is rejected. If none has ever loaded, every request is refused (fail closed: a
// configured revocation check that silently does nothing is worse than none). After one good
// load, a later bad file keeps the last good list and logs an error, so a botched update does
// not take the whole fleet offline. An expired CRL (past NextUpdate) still applies its list
// and logs a warning once per file version.

import (
	"bytes"
	"crypto/sha256"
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
	serials  map[string]map[string]bool // issuer CA key (sha256 of its public key) -> revoked serials
	cas      []*x509.Certificate        // client CAs from the last good load
	issuerOf map[[32]byte]string         // certificate (sha256 of DER) -> its CA's key id; reset on reload
	loaded   bool
	lastErr  error
}

// caKeyID names a CA by its key: CAs that share a name but not a key stay apart.
func caKeyID(ca *x509.Certificate) string {
	h := sha256.Sum256(ca.RawSubjectPublicKeyInfo)
	return string(h[:])
}

// issuerKeyID is the key id of the loaded client CA that signed cert, or "" if none did.
func (rv *revocations) issuerKeyID(cert *x509.Certificate) string {
	fp := sha256.Sum256(cert.Raw)
	if id, ok := rv.issuerOf[fp]; ok {
		return id
	}
	id := ""
	for _, ca := range rv.cas {
		if bytes.Equal(ca.RawSubject, cert.RawIssuer) && cert.CheckSignatureFrom(ca) == nil {
			id = caKeyID(ca)
			break
		}
	}
	if len(rv.issuerOf) > 10000 { // bounded: one entry per distinct agent certificate
		rv.issuerOf = map[[32]byte]string{}
	}
	rv.issuerOf[fp] = id
	return id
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

// parseCRLs reads every CRL in the file: concatenated PEM blocks, or one DER CRL.
func parseCRLs(raw []byte) ([]*x509.RevocationList, error) {
	var out []*x509.RevocationList
	for rest := raw; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		crl, err := x509.ParseRevocationList(b.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, crl)
	}
	if len(out) == 0 {
		crl, err := parseCRL(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, crl)
	}
	return out, nil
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
	crls, err := parseCRLs(raw)
	if err != nil {
		rv.fail(fmt.Errorf("revocation list %s does not parse: %w", rv.path, err))
		return
	}
	caRaw, err := os.ReadFile(rv.caPath)
	if err != nil {
		rv.fail(fmt.Errorf("client CA %s: %w", rv.caPath, err))
		return
	}
	var cas []*x509.Certificate
	for rest := caRaw; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			cas = append(cas, c)
		}
	}
	sets, total := map[string]map[string]bool{}, 0
	for i, crl := range crls {
		var ca *x509.Certificate
		for _, c := range cas {
			if crl.CheckSignatureFrom(c) == nil {
				ca = c
				break
			}
		}
		if ca == nil {
			rv.fail(fmt.Errorf("revocation list %d of %d is not signed by a client CA: file ignored", i+1, len(crls)))
			return
		}
		issuer := caKeyID(ca)
		if sets[issuer] == nil {
			sets[issuer] = map[string]bool{}
		}
		for _, e := range crl.RevokedCertificateEntries {
			sets[issuer][e.SerialNumber.String()] = true // several CRLs of one CA: the union
		}
		total += len(crl.RevokedCertificateEntries)
		if !crl.NextUpdate.IsZero() && rv.now().After(crl.NextUpdate) {
			rv.log.Warn("revocation list is past its NextUpdate; still applying it - issue a new one",
				"issuer", ca.Subject.CommonName, "next_update", crl.NextUpdate)
		}
	}
	rv.serials, rv.cas, rv.issuerOf, rv.loaded, rv.lastErr = sets, cas, map[[32]byte]string{}, true, nil
	rv.modTime, rv.size = st.ModTime(), st.Size()
	rv.log.Info("revocation lists loaded", "issuers", len(sets), "revoked", total)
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
	revoked, covered := rv.serials[rv.issuerKeyID(cert)]
	if !covered {
		return fmt.Errorf("no revocation list for the issuer of %q (%s): refusing", cert.Subject.CommonName, cert.Issuer.CommonName)
	}
	if revoked[cert.SerialNumber.String()] {
		return fmt.Errorf("client certificate %q (serial %s) is revoked", cert.Subject.CommonName, cert.SerialNumber)
	}
	return nil
}
