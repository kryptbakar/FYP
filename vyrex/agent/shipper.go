package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync/atomic"
	"time"
)

// Shipper batches envelopes and POSTs them to ingest-edge over mutual TLS.
// A bounded channel gives the agent its own back-pressure: if ingest-edge is
// unreachable, collectors block rather than the agent ballooning in memory.
//
// Disk spool (review fix D2). A batch that still fails after its retries for a
// RETRYABLE reason (network error, 5xx, 429, 401/403) used to be dropped — any outage
// longer than ~15 s lost telemetry. It is now written to spoolDir (on the persistent
// state volume, so it survives restarts) and resent oldest-first on each flush tick;
// a spooled batch is deleted only after the server accepts it. The spool is bounded
// (spoolMax bytes): when full, the OLDEST batches go first and the loss is logged,
// never silent. A permanent rejection (400: malformed data) is not spooled — resending
// cannot fix it.
type Shipper struct {
	url      string
	token    string
	client   *http.Client
	ch       chan Envelope
	batch    int
	flush    time.Duration
	log      *slog.Logger
	spoolDir string
	spoolMax int64
	attempts int           // retries per batch before spooling
	backoff  time.Duration // first retry delay (doubles, capped at 8 s)
	seq      atomic.Uint64
}

// errPermanent marks a rejection that retrying cannot fix (malformed data).
type errPermanent struct{ error }

func newShipper(cfg Config, log *slog.Logger) (*Shipper, error) {
	tlsCfg, err := buildClientTLS(cfg)
	if err != nil {
		return nil, err
	}
	return &Shipper{
		url:   cfg.IngestURL,
		token: cfg.AgentToken,
		client: &http.Client{
			Timeout:   20 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
		},
		ch:       make(chan Envelope, cfg.BatchSize*4),
		batch:    cfg.BatchSize,
		flush:    cfg.FlushEvery,
		log:      log,
		spoolDir: filepath.Join(cfg.StateDir, "spool"),
		spoolMax: int64(cfg.SpoolMaxMB) << 20,
		attempts: 5,
		backoff:  500 * time.Millisecond,
	}, nil
}

func buildClientTLS(cfg Config) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
	if err != nil {
		return nil, fmt.Errorf("load client cert: %w", err)
	}
	caPEM, err := os.ReadFile(cfg.CACert)
	if err != nil {
		return nil, fmt.Errorf("read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("CA: no certs parsed")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// apiClient is the HTTP client for the command and hunt channel. In production that channel is
// HTTPS with a certificate from the site's own CA (FR-AIR-03, NFR-SEC-06), which the host's
// system store does not know, so the CA the agent already pins for ingest is trusted as well.
// Verification is never turned off: without a readable CA file only the system store counts.
func apiClient(cfg Config, timeout time.Duration) *http.Client {
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if pem, err := os.ReadFile(cfg.CACert); err == nil {
		pool.AppendCertsFromPEM(pem)
	}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
}

// Submit hands an envelope to the shipper (blocks if the buffer is full).
func (s *Shipper) Submit(e Envelope) { s.ch <- e }

// Run accumulates envelopes and flushes on batch-size or the flush interval,
// until ctx is cancelled (then it drains what's left).
func (s *Shipper) Run(ctx context.Context) {
	ticker := time.NewTicker(s.flush)
	defer ticker.Stop()
	buf := make([]Envelope, 0, s.batch)

	for {
		select {
		case <-ctx.Done():
			s.drain(&buf)
			return
		case e := <-s.ch:
			buf = append(buf, e)
			if len(buf) >= s.batch {
				s.send(buf)
				buf = buf[:0]
			}
		case <-ticker.C:
			if len(buf) > 0 {
				s.send(buf)
				buf = buf[:0]
			}
			s.replaySpool(20)
		}
	}
}

func (s *Shipper) drain(buf *[]Envelope) {
	// Pull anything still queued, then flush.
	for {
		select {
		case e := <-s.ch:
			*buf = append(*buf, e)
		default:
			if len(*buf) > 0 {
				s.send(*buf)
			}
			return
		}
	}
}

// send POSTs a batch with bounded exponential-backoff retry. Ingest-edge may be
// briefly unavailable (starting up, rolling) — telemetry should survive that, and if
// the outage outlasts the retries the batch goes to the disk spool, not the bin.
func (s *Shipper) send(batch []Envelope) {
	body, err := json.Marshal(batch)
	if err != nil {
		s.log.Error("marshal batch", "err", err)
		return
	}
	backoff := s.backoff
	for attempt := 1; attempt <= s.attempts; attempt++ {
		if err = s.post(body); err == nil {
			s.log.Info("shipped", "count", len(batch))
			return
		}
		var perm errPermanent
		if errors.As(err, &perm) {
			s.log.Error("batch rejected by ingest-edge; not retrying", "count", len(batch), "err", err)
			return
		}
		s.log.Warn("ship failed; retrying", "attempt", attempt, "err", err)
		if attempt < s.attempts {
			time.Sleep(backoff)
			if backoff < 8*time.Second {
				backoff *= 2
			}
		}
	}
	if serr := s.spool(body); serr != nil {
		s.log.Error("ingest unreachable AND spool failed: batch lost", "count", len(batch), "err", serr)
		return
	}
	s.log.Warn("ingest unreachable; batch spooled to disk for resend", "count", len(batch))
}

// spool writes one batch atomically (tmp + rename), named so lexical order = age.
func (s *Shipper) spool(body []byte) error {
	if err := os.MkdirAll(s.spoolDir, 0o700); err != nil {
		return err
	}
	name := fmt.Sprintf("%020d-%06d.json", time.Now().UnixNano(), s.seq.Add(1)%1000000)
	tmp := filepath.Join(s.spoolDir, "."+name+".tmp")
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.spoolDir, name)); err != nil {
		return err
	}
	s.enforceSpoolCap()
	return nil
}

// spooled lists spooled batch files, oldest first.
func (s *Shipper) spooled() []string {
	m, _ := filepath.Glob(filepath.Join(s.spoolDir, "*.json"))
	sort.Strings(m)
	return m
}

// enforceSpoolCap drops the OLDEST batches while the spool exceeds its cap, and says so.
func (s *Shipper) enforceSpoolCap() {
	files := s.spooled()
	var total int64
	sizes := make([]int64, len(files))
	for i, f := range files {
		if st, err := os.Stat(f); err == nil {
			sizes[i] = st.Size()
			total += sizes[i]
		}
	}
	for i := 0; total > s.spoolMax && i < len(files)-1; i++ { // always keep the newest
		if os.Remove(files[i]) == nil {
			total -= sizes[i]
			s.log.Error("spool full: dropped oldest spooled batch", "file", filepath.Base(files[i]), "cap_bytes", s.spoolMax)
		}
	}
}

// replaySpool resends up to max spooled batches, oldest first. It stops at the first
// retryable failure (the server is still down) and keeps that batch for the next tick.
func (s *Shipper) replaySpool(max int) {
	for i, f := range s.spooled() {
		if i >= max {
			return
		}
		body, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if err := s.post(body); err != nil {
			var perm errPermanent
			if errors.As(err, &perm) {
				s.log.Error("spooled batch rejected by ingest-edge; discarding it", "file", filepath.Base(f), "err", err)
				_ = os.Remove(f)
				continue
			}
			return // still unreachable: try again next tick
		}
		_ = os.Remove(f)
		s.log.Info("resent spooled batch", "file", filepath.Base(f))
	}
}

func (s *Shipper) post(body []byte) error {
	req, err := http.NewRequest(http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err // network failure: retryable
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		e := fmt.Errorf("http %d: %s", resp.StatusCode, string(b))
		switch resp.StatusCode {
		case http.StatusRequestTimeout, http.StatusTooManyRequests,
			http.StatusUnauthorized, http.StatusForbidden: // server busy, or credentials being fixed
			return e
		}
		if resp.StatusCode >= 500 {
			return e // server-side failure (ingest-edge answers 503 when the broker is down)
		}
		return errPermanent{e} // 400/413/422: the data itself is unacceptable
	}
	io.Copy(io.Discard, resp.Body)
	return nil
}
