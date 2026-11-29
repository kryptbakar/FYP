package main

// The status ingest-edge returns must tell the agent the truth (review fix D2).
//
// Before: a broker failure was counted as a "rejection". With any item accepted the
// reply was 200, so the agent discarded the batch and lost the failed items; with none
// accepted it was 400 ("your data is bad"), so they were lost again.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nats-io/nats.go"
)

// fakeJS fails the publishes whose 0-based call index is in failOn.
type fakeJS struct {
	calls  int
	failOn map[int]bool
}

func (f *fakeJS) Publish(subj string, data []byte, opts ...nats.PubOpt) (*nats.PubAck, error) {
	i := f.calls
	f.calls++
	if f.failOn[i] {
		return nil, errors.New("nats: timeout")
	}
	return &nats.PubAck{Stream: "TELEMETRY", Sequence: uint64(i + 1)}, nil
}

func envelope(i int) string {
	return fmt.Sprintf(`{"schema_version":"1.0","event_id":"00000000-0000-4000-8000-%012d",
	  "agent_id":"agent-001","host":{"host_id":"h","hostname":"h"},
	  "collected_at":"2026-11-28T10:00:00Z","kind":"system_info",
	  "payload":{"metric":"cpu_pct","value":1}}`, i)
}

const badEnvelope = `{"schema_version":"1.0","event_id":"not-a-uuid"}`

func post(t *testing.T, js publisher, items ...string) (int, ingestResult, http.Header) {
	t.Helper()
	sch, err := compileSchema()
	if err != nil {
		t.Fatal(err)
	}
	s := &server{js: js, schema: sch, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		limek: newRateLimiter(0, 0)} // no TLS, no token: lab mode
	req := httptest.NewRequest(http.MethodPost, "/v1/telemetry", strings.NewReader("["+strings.Join(items, ",")+"]"))
	rec := httptest.NewRecorder()
	s.handleTelemetry(rec, req)
	var res ingestResult
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	return rec.Code, res, rec.Header()
}

func TestAllPublishedIs200(t *testing.T) {
	code, res, _ := post(t, &fakeJS{}, envelope(1), envelope(2))
	if code != 200 || res.Accepted != 2 {
		t.Fatalf("got %d %+v", code, res)
	}
}

func TestPartialBrokerFailureIs503NotOK(t *testing.T) {
	code, res, hdr := post(t, &fakeJS{failOn: map[int]bool{1: true}}, envelope(1), envelope(2), envelope(3))
	if code != http.StatusServiceUnavailable {
		t.Fatalf("partial publish failure must be 503 so the agent retries; got %d %+v", code, res)
	}
	if res.Accepted != 2 || res.Retryable != 1 || res.Rejected != 0 || hdr.Get("Retry-After") == "" {
		t.Fatalf("wrong accounting: %+v retry-after=%q", res, hdr.Get("Retry-After"))
	}
}

func TestTotalBrokerFailureIs503NotBadRequest(t *testing.T) {
	code, res, _ := post(t, &fakeJS{failOn: map[int]bool{0: true, 1: true}}, envelope(1), envelope(2))
	if code != http.StatusServiceUnavailable || res.Retryable != 2 {
		t.Fatalf("a broker outage is not the agent's fault (was 400); got %d %+v", code, res)
	}
}

func TestBadEnvelopesAloneStill400(t *testing.T) {
	code, res, _ := post(t, &fakeJS{}, badEnvelope)
	if code != http.StatusBadRequest || res.Rejected != 1 || res.Retryable != 0 {
		t.Fatalf("got %d %+v", code, res)
	}
}

func TestBadEnvelopePlusGoodOnesIs200WithTheRejectionReported(t *testing.T) {
	// Retrying cannot fix a malformed envelope, so this is not a 503.
	code, res, _ := post(t, &fakeJS{}, envelope(1), badEnvelope)
	if code != 200 || res.Accepted != 1 || res.Rejected != 1 {
		t.Fatalf("got %d %+v", code, res)
	}
}

func TestBrokerFailureOutranksBadEnvelopes(t *testing.T) {
	code, res, _ := post(t, &fakeJS{failOn: map[int]bool{0: true}}, envelope(1), badEnvelope)
	if code != http.StatusServiceUnavailable || res.Retryable != 1 || res.Rejected != 1 {
		t.Fatalf("got %d %+v", code, res)
	}
}
