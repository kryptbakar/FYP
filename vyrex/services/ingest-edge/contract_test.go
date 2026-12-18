package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The agent writes one real envelope per kind it ships (agent/contract_test.go,
// VYREX_CONTRACT_OUT); every one must pass the schema this edge enforces, or that kind of
// telemetry is rejected at admission and never stored. scripts/test-live.sh edge sets
// AGENT_CONTRACT_DIR after running the agent's writer in the same container.
func TestAgentEnvelopesPassTheEdgeSchema(t *testing.T) {
	dir := os.Getenv("AGENT_CONTRACT_DIR")
	if dir == "" {
		t.Skip("AGENT_CONTRACT_DIR not set (scripts/test-live.sh edge sets it)")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) < 8 {
		t.Fatalf("only %d agent envelopes in %s", len(files), dir)
	}
	schema, err := compileSchema()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, _ := os.ReadFile(f)
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if err := schema.Validate(doc); err != nil {
			t.Errorf("%s rejected by the edge schema: %v", filepath.Base(f), err)
		}
	}
}
