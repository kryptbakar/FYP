package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"testing"
	"time"
)

// contractSamples returns one real sample per telemetry kind the agent ships, built by the
// same functions the collectors call. The ingest edge validates every envelope against
// schema/telemetry/v1/envelope.schema.json and drops any that fail, so a payload that drifts
// from the schema is silently lost telemetry. Item 49 found two such kinds: process_event
// (the agent sent "comm", the schema requires "name") and runtime_package (not in the enum).
func contractSamples(t *testing.T) []Sample {
	t.Helper()
	rt, err := fakeHost(t).Collect(context.Background())
	if err != nil || len(rt) == 0 {
		t.Fatalf("runtime samples: %v (%d)", err, len(rt))
	}
	snap := "s1"
	return []Sample{
		metric("cpu_percent", 12.5, "percent"),
		flow("tcp", "outbound", "10.0.0.5", 40000, "10.0.0.9", 4444),
		fimEvent("/etc/passwd", "modified", fileState{fp: "ab12", mode: 0o644, uid: 0, gid: 0}),
		fimEvent("/usr/bin/helper", "attr", fileState{fp: "ab12", mode: 0o755 | os.ModeSetuid, uid: 0, gid: 0}),
		fimEvent("/etc/cron.d/x", "deleted", fileState{uid: -1}),
		procEvent(procInfo{pid: 4242, ppid: 1, uid: 0, name: "bash", cmdline: "bash -c id",
			exe: "/usr/bin/bash", cwd: "/root", user: "root", parent: "sshd",
			parentExe: "/usr/sbin/sshd", parentCmd: "sshd: root@pts/0"}),
		procEvent(procInfo{pid: 4243, uid: -1, name: "kworker"}),
		rt[0],
		auditContractSample(t),
		yaraMatch("webshell_php", "/tmp/x.php", 12),
		osqueryRow("listening_ports", map[string]any{"port": "22", "pid": "1"}, nil, 1),
		osqueryRow("deb_packages", map[string]any{"name": "bash", "version": "5.2"}, &snap, 300),
		deviceSample("attached", usbDevice{ID: "1-1", Vendor: "05ac", Product: "12a8",
			Name: "Keyboard", Classes: []string{"hid_keyboard"}}),
		func() Sample {
			s := deviceSample("keystroke_timing", usbDevice{ID: "1-1", Classes: []string{"hid_keyboard"}})
			for k, v := range keystrokeVerdict([]time.Duration{2 * time.Millisecond, 3 * time.Millisecond}) {
				s.Payload[k] = v
			}
			s.Payload["input_node"], s.Payload["window_s"] = "event3", 30
			return s
		}(),
	}
}

// Every `Kind: "..."` literal in the agent's source must have a contract sample, so a new
// collector cannot ship a kind the edge has never been shown.
func TestContractSamplesCoverEveryKindTheAgentEmits(t *testing.T) {
	re := regexp.MustCompile(`Kind:\s+"([a-z_]+)"`)
	emitted := map[string]bool{}
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if filepath.Ext(f) != ".go" || len(f) > 8 && f[len(f)-8:] == "_test.go" {
			continue
		}
		b, _ := os.ReadFile(f)
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			emitted[m[1]] = true
		}
	}
	covered := map[string]bool{}
	for _, s := range contractSamples(t) {
		covered[s.Kind] = true
	}
	var missing []string
	for k := range emitted {
		if !covered[k] {
			missing = append(missing, k)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 || len(emitted) < 8 {
		t.Fatalf("kinds without a contract sample: %v (found %d kinds)", missing, len(emitted))
	}
}

// With VYREX_CONTRACT_OUT set, write each sample as the envelope the shipper would send; the
// ingest-edge suite then validates them with the edge's own embedded schema
// (services/ingest-edge/contract_test.go; scripts/test-live.sh edge runs both).
func TestWriteContractEnvelopes(t *testing.T) {
	out := os.Getenv("VYREX_CONTRACT_OUT")
	if out == "" {
		t.Skip("VYREX_CONTRACT_OUT not set")
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	f := newFactory(Config{AgentID: "agent-001", HostID: "host-1", Hostname: "host-1", OS: "linux"})
	for i, s := range contractSamples(t) {
		b, err := json.Marshal(f.wrap(s))
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Join(out, s.Kind+"-"+itoa(int64(i))+".json")
		if err := os.WriteFile(name, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSampleAtBecomesCollectedAt(t *testing.T) {
	f := newFactory(Config{AgentID: "a", HostID: "h", Hostname: "h"})
	at := time.Date(2026, 12, 18, 1, 2, 3, 4000, time.UTC)
	if got := f.wrap(Sample{Kind: "process_event", Payload: map[string]any{}, At: at}).CollectedAt; got != "2026-12-18T01:02:03.000004Z" {
		t.Fatalf("collected_at %q", got)
	}
}
