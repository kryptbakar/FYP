package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// huntServer plays the API: it hands out hunts until each is answered with a 200.
type huntServer struct {
	sync.Mutex
	hunts   []huntSpec
	answers []map[string]any
	status  int // what a poll is answered with, when not 200
	refuse  int // how many answers to refuse first
}

func (s *huntServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.Lock()
	defer s.Unlock()
	if r.Method == http.MethodGet {
		if s.status != 0 {
			w.WriteHeader(s.status)
			_, _ = io.WriteString(w, `{"detail":"agent 'a1' has no credential"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(s.hunts)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	if s.refuse > 0 || m["rows"] == nil { // as the real server: rows must be a list
		s.refuse--
		w.WriteHeader(http.StatusUnprocessableEntity)
		return
	}
	s.answers = append(s.answers, m)
	s.hunts = nil
}

func startHunter(t *testing.T, s *huntServer) (*Hunter, *bytes.Buffer) {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	var logs bytes.Buffer
	return newHunter(Config{AgentID: "a1", HostID: "h1", APIURL: srv.URL, APIToken: "t"}, slog.New(slog.NewTextHandler(&logs, nil))), &logs
}

func TestAHuntThatFindsNothingIsAnsweredOnce(t *testing.T) {
	// It used to send "rows": null, which the server refuses, and to collect again for ever.
	s := &huntServer{hunts: []huntSpec{{ID: 7, Artifact: "file_search", Query: filepath.Join(t.TempDir(), "nothing-*")}}}
	h, _ := startHunter(t, s)
	h.poll(context.Background())
	h.poll(context.Background())
	if len(s.answers) != 1 {
		t.Fatalf("want one answer, got %d", len(s.answers))
	}
	a := s.answers[0]
	if rows, ok := a["rows"].([]any); !ok || len(rows) != 0 || a["error"] != "" || a["asset_id"] != "h1" {
		t.Errorf("want an empty list and no error, got %v", a)
	}
}

func TestAnAnswerTheServerRefusedIsSentAgain(t *testing.T) {
	f := filepath.Join(t.TempDir(), "found.txt")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &huntServer{refuse: 1, hunts: []huntSpec{{ID: 8, Artifact: "file_search", Query: f}}}
	h, logs := startHunter(t, s)
	h.poll(context.Background())
	if len(s.answers) != 0 || !strings.Contains(logs.String(), "not accepted") {
		t.Fatalf("a refused answer was not noticed: %s", logs)
	}
	h.poll(context.Background())
	if len(s.answers) != 1 || len(s.answers[0]["rows"].([]any)) != 1 {
		t.Fatalf("not sent again: %v", s.answers)
	}
}

func TestAHostThatCannotLookSaysWhy(t *testing.T) {
	h, _ := startHunter(t, &huntServer{})
	for spec, want := range map[huntSpec]string{
		{Artifact: "registry"}:                "does not know the artifact",
		{Artifact: "file_search", Query: "["}: "not a valid file pattern",
		{Artifact: "osquery"}:                 "no query was given",
	} {
		if _, got := h.collect(spec); !strings.Contains(got, want) {
			t.Errorf("%v: got %q, want %q", spec, got, want)
		}
	}
}

func TestARefusedAgentSaysSoInItsLogButNotAtEveryPoll(t *testing.T) {
	s := &huntServer{status: http.StatusUnauthorized}
	h, logs := startHunter(t, s)
	for range 5 {
		h.poll(context.Background())
	}
	if n := strings.Count(logs.String(), "level=WARN"); n != 1 || !strings.Contains(logs.String(), "has no credential") {
		t.Fatalf("want one warning with the server's reason, got %d: %s", n, logs)
	}
}

func TestHuntsAreOnWhenTheAgentHasACredential(t *testing.T) {
	// Off everywhere before: nothing set HUNT_ENABLED, so no hunt could ever be answered.
	for _, c := range []struct {
		token, flag string
		want        bool
	}{{"", "", false}, {"vxa_x", "", true}, {"vxa_x", "false", false}, {"", "true", true}} {
		t.Setenv("AGENT_API_TOKEN", c.token)
		t.Setenv("HUNT_ENABLED", c.flag)
		if got := loadConfig().HuntEnabled; got != c.want {
			t.Errorf("token %q, HUNT_ENABLED %q: got %v", c.token, c.flag, got)
		}
	}
}
