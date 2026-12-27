package main

// Hunter — the agent end of the live-hunt channel (Velociraptor pattern).
//
// It polls the server for read-only collection tasks ("hunts"), gathers the requested
// artifact (running processes / listening ports / a file search / an osquery query), and
// returns the rows. It is COLLECTION-ONLY — it never runs a destructive action, so unlike
// the active-response responder it carries no signed-command machinery.
//
// HONEST SCOPE (verify on a Linux endpoint): the collectors read /proc and shell out to
// osqueryi, so they only produce real rows on Linux with those facilities present (elsewhere
// they return empty). This file builds and vets on any platform; end-to-end collection is
// verified on a real Linux host running the agent against the API.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Hunter struct {
	cfg     Config
	client  *http.Client
	log     *slog.Logger
	refused refusals
}

func newHunter(cfg Config, log *slog.Logger) *Hunter {
	return &Hunter{cfg: cfg, client: apiClient(cfg, 20*time.Second), log: log}
}

type huntSpec struct {
	ID       int    `json:"id"`
	Artifact string `json:"artifact"`
	Query    string `json:"query"`
	Target   string `json:"target"`
}

func (hn *Hunter) Run(ctx context.Context) {
	hn.log.Info("hunter up (live-hunt channel)", "api", hn.cfg.APIURL, "poll", hn.cfg.HuntPoll.String())
	t := time.NewTicker(hn.cfg.HuntPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			hn.poll(ctx)
		}
	}
}

func (hn *Hunter) poll(ctx context.Context) {
	url := fmt.Sprintf("%s/v1/agents/%s/hunts", hn.cfg.APIURL, hn.cfg.AgentID)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+hn.cfg.APIToken)
	req.Header.Set(AgentTimeHeader, time.Now().UTC().Format(time.RFC3339Nano))
	resp, err := hn.client.Do(req)
	if err != nil {
		return // server unreachable this tick
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		hn.refused.warn(hn.log, "hunts", resp)
		return
	}
	var hunts []huntSpec
	if json.NewDecoder(resp.Body).Decode(&hunts) != nil {
		return
	}
	for _, h := range hunts {
		rows, problem := hn.collect(h)
		if err := hn.submit(h.ID, rows, problem); err != nil {
			hn.log.Warn("hunt answer not accepted; it is sent again at the next check", "hunt", h.ID, "err", err)
			continue
		}
		hn.log.Info("hunt answered", "hunt", h.ID, "artifact", h.Artifact, "rows", len(rows), "problem", problem)
	}
}

// collect returns the rows, and in words why this host could not look (empty when it could).
// "Looked and found nothing" and "could not look" are different answers, and an analyst who
// cannot tell them apart will read the second as the first.
func (hn *Hunter) collect(h huntSpec) ([]map[string]any, string) {
	switch h.Artifact {
	case "processes":
		if rows := collectProcesses(); len(rows) > 0 {
			return rows, ""
		}
		return nil, "this host has no readable /proc" // a running agent is itself a process
	case "listening_ports":
		if _, err := os.Stat("/proc/net/tcp"); err != nil {
			return nil, "this host has no readable /proc/net/tcp"
		}
		return collectListeningPorts(), ""
	case "file_search":
		return collectFileSearch(h.Query)
	case "osquery":
		return collectOsquery(h.Query)
	default:
		return nil, "this agent does not know the artifact " + strconv.Quote(h.Artifact)
	}
}

func collectProcesses() []map[string]any {
	var out []map[string]any
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		base := "/proc/" + e.Name()
		out = append(out, map[string]any{
			"pid": pid, "ppid": readPPID(base + "/stat"),
			"comm": readTrimmed(base + "/comm"), "cmdline": readCmdline(base + "/cmdline"),
		})
	}
	return out
}

func collectListeningPorts() []map[string]any {
	var out []map[string]any
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for i, ln := range strings.Split(string(b), "\n") {
			if i == 0 {
				continue // header row
			}
			fields := strings.Fields(ln)
			if len(fields) < 4 || fields[3] != "0A" { // 0A = TCP LISTEN
				continue
			}
			lp := strings.Split(fields[1], ":")
			if len(lp) != 2 {
				continue
			}
			port, _ := strconv.ParseInt(lp[1], 16, 32)
			out = append(out, map[string]any{"proto": filepath.Base(f), "port": int(port), "state": "LISTEN"})
		}
	}
	return out
}

func collectFileSearch(glob string) ([]map[string]any, string) {
	if glob == "" {
		glob = "/tmp/*"
	}
	matches, err := filepath.Glob(glob)
	if err != nil {
		return nil, "not a valid file pattern: " + glob
	}
	var out []map[string]any
	for _, m := range matches {
		info, serr := os.Stat(m)
		if serr != nil {
			continue
		}
		out = append(out, map[string]any{
			"path": m, "size": info.Size(), "mode": info.Mode().String(),
			"modified": info.ModTime().UTC().Format(time.RFC3339),
		})
		if len(out) >= huntMaxRows {
			return out, fmt.Sprintf("stopped at %d files; %d matched", huntMaxRows, len(matches))
		}
	}
	return out, ""
}

func collectOsquery(query string) ([]map[string]any, string) {
	if query == "" {
		return nil, "no query was given"
	}
	// Re-check on the agent before anything runs (review fix D1.4): the server's check alone
	// would mean that whoever controls the server can run any query here.
	if err := checkOsquery(query); err != nil {
		return nil, "refused by this agent's osquery policy: " + err.Error()
	}
	bin, err := exec.LookPath("osqueryi")
	if err != nil {
		return nil, "osquery is not installed on this host"
	}
	ctx, cancel := context.WithTimeout(context.Background(), huntOsqueryTimeout)
	defer cancel()
	var out, errOut bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, "--json", query)
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Sprintf("osquery did not finish within %s", huntOsqueryTimeout)
		}
		return nil, "osquery failed: " + firstLine(errOut.String(), err.Error())
	}
	var rows []map[string]any
	if err := json.Unmarshal(out.Bytes(), &rows); err != nil {
		return nil, "osquery's answer could not be read"
	}
	if len(rows) > huntMaxRows {
		return rows[:huntMaxRows], fmt.Sprintf("only the first %d of %d rows were sent", huntMaxRows, len(rows))
	}
	return rows, ""
}

const (
	huntMaxRows        = 500
	huntOsqueryTimeout = 60 * time.Second // a heavy query must not hold up every later hunt
)

func firstLine(s, fallback string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	if s == "" {
		return fallback
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func (hn *Hunter) submit(huntID int, rows []map[string]any, problem string) error {
	if rows == nil {
		// A nil slice becomes JSON null, which the server refuses. The hunt then stayed open and
		// was collected again at every check, for ever.
		rows = []map[string]any{}
	}
	body, err := json.Marshal(map[string]any{"asset_id": hn.cfg.HostID, "rows": rows, "error": problem})
	if err != nil {
		return err
	}
	url := fmt.Sprintf("%s/v1/hunts/%d/results", hn.cfg.APIURL, huntID)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+hn.cfg.APIToken)
	req.Header.Set("agent-id", hn.cfg.AgentID)
	resp, err := hn.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server answered %d: %s", resp.StatusCode, serverReason(resp))
	}
	return nil
}

// refusals reports a server that turns this agent away, without filling the log: the first
// time, then every ten minutes. It used to be silent, so an agent nobody had enrolled looked
// healthy while it never received a command or a hunt.
type refusals struct{ last time.Time }

func (f *refusals) warn(log *slog.Logger, what string, resp *http.Response) {
	if time.Since(f.last) < 10*time.Minute {
		return
	}
	f.last = time.Now()
	log.Warn("the server refuses this agent: no "+what+" can arrive", "status", resp.StatusCode, "reason", serverReason(resp),
		"fix", "enrol the agent (python -m app.agent_auth enroll <agent-id> <host>) and set AGENT_API_TOKEN")
}

// serverReason is the API's own explanation ({"detail": ...}) of a refusal.
func serverReason(resp *http.Response) string {
	var d struct {
		Detail any `json:"detail"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	if json.Unmarshal(b, &d) == nil && d.Detail != nil {
		return firstLine(fmt.Sprint(d.Detail), "")
	}
	return firstLine(string(b), "no reason given")
}
