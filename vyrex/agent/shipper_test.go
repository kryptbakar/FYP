package main

// Disk spool (review fix D2). Before: a batch that failed 5 retries (~15 s) was dropped,
// so any ingest outage longer than that lost telemetry. These tests drive a real HTTP
// server through outages and recoveries and check what reaches it.

import (
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeIngest struct {
	srv      *httptest.Server
	status   atomic.Int32 // what to answer
	mu       sync.Mutex
	received []Envelope
}

func newFakeIngest(t *testing.T) *fakeIngest {
	f := &fakeIngest{}
	f.status.Store(http.StatusOK)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := int(f.status.Load())
		if code == http.StatusOK {
			var b []Envelope
			_ = json.NewDecoder(r.Body).Decode(&b)
			f.mu.Lock()
			f.received = append(f.received, b...)
			f.mu.Unlock()
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIngest) got() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.received) }

func testShipper(t *testing.T, url, dir string, maxBytes int64) *Shipper {
	return &Shipper{url: url, client: &http.Client{Timeout: 2 * time.Second}, batch: 10,
		flush: time.Hour, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		spoolDir: dir, spoolMax: maxBytes, attempts: 2, backoff: time.Millisecond}
}

func batchOf(n int, tag string) []Envelope {
	out := make([]Envelope, n)
	for i := range out {
		out[i] = Envelope{EventID: tag + "-" + string(rune('a'+i)), Kind: "system_info"}
	}
	return out
}

func TestOutageLongerThanRetriesSpoolsInsteadOfDropping(t *testing.T) {
	f := newFakeIngest(t)
	dir := t.TempDir()
	s := testShipper(t, f.srv.URL, dir, 1<<20)

	f.status.Store(http.StatusServiceUnavailable) // broker down -> ingest-edge 503
	s.send(batchOf(3, "x"))
	if n := len(s.spooled()); n != 1 {
		t.Fatalf("expected the batch on disk, found %d spooled files", n)
	}

	f.status.Store(http.StatusOK) // recovered
	s.replaySpool(10)
	if f.got() != 3 || len(s.spooled()) != 0 {
		t.Fatalf("after recovery: server got %d envelopes, %d files left", f.got(), len(s.spooled()))
	}
}

func TestUnreachableServerSpoolsToo(t *testing.T) {
	dir := t.TempDir()
	s := testShipper(t, "http://127.0.0.1:1/v1/telemetry", dir, 1<<20) // nothing listens
	s.send(batchOf(2, "y"))
	if len(s.spooled()) != 1 {
		t.Fatal("a network failure must spool, not drop")
	}
}

func TestSpoolSurvivesAnAgentRestart(t *testing.T) {
	f := newFakeIngest(t)
	dir := t.TempDir()
	f.status.Store(http.StatusServiceUnavailable)
	testShipper(t, f.srv.URL, dir, 1<<20).send(batchOf(4, "z"))

	f.status.Store(http.StatusOK)
	testShipper(t, f.srv.URL, dir, 1<<20).replaySpool(10) // a NEW shipper: the restarted agent
	if f.got() != 4 {
		t.Fatalf("restarted agent resent %d of 4 spooled envelopes", f.got())
	}
}

func TestReplayStopsWhileTheServerIsStillDownAndKeepsTheBatch(t *testing.T) {
	f := newFakeIngest(t)
	dir := t.TempDir()
	s := testShipper(t, f.srv.URL, dir, 1<<20)
	f.status.Store(http.StatusServiceUnavailable)
	s.send(batchOf(1, "a"))
	s.send(batchOf(1, "b"))
	s.replaySpool(10)
	if len(s.spooled()) != 2 {
		t.Fatal("replay must not discard batches while the server still refuses them")
	}
}

func TestMalformedDataIsNotSpooledForever(t *testing.T) {
	f := newFakeIngest(t)
	dir := t.TempDir()
	s := testShipper(t, f.srv.URL, dir, 1<<20)
	f.status.Store(http.StatusBadRequest) // permanent: resending cannot fix it
	s.send(batchOf(2, "bad"))
	if len(s.spooled()) != 0 {
		t.Fatal("a 400 must not be spooled")
	}
}

func TestSpoolIsBoundedAndDropsTheOldestFirst(t *testing.T) {
	f := newFakeIngest(t)
	dir := t.TempDir()
	s := testShipper(t, f.srv.URL, dir, 300) // tiny cap: room for ~2 batches
	f.status.Store(http.StatusServiceUnavailable)
	for _, tag := range []string{"old1", "old2", "old3", "newest"} {
		s.send(batchOf(1, tag))
		time.Sleep(2 * time.Millisecond)
	}
	files := s.spooled()
	if len(files) == 0 || len(files) >= 4 {
		t.Fatalf("cap not enforced: %d files", len(files))
	}
	last, _ := os.ReadFile(files[len(files)-1])
	var b []Envelope
	_ = json.Unmarshal(last, &b)
	if b[0].EventID != "newest-a" {
		t.Fatalf("the newest batch must be kept; newest on disk is %q", b[0].EventID)
	}
	first, _ := os.ReadFile(files[0])
	_ = json.Unmarshal(first, &b)
	if b[0].EventID == "old1-a" {
		t.Fatal("the OLDEST batch should have been dropped first")
	}
}

// The command channel must verify the server against the site CA, and refuse any other server.
func TestAPIClientTrustsTheSiteCAAndNothingElse(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := apiClient(Config{CACert: ca}, time.Second).Get(srv.URL); err != nil {
		t.Fatalf("site CA not trusted: %v", err)
	} else {
		r.Body.Close()
	}
	if r, err := apiClient(Config{CACert: "/nonexistent"}, time.Second).Get(srv.URL); err == nil {
		r.Body.Close()
		t.Fatal("a server outside the system store and the site CA was accepted")
	}
}
