package main

// Agent copy of the osquery hunt policy, checked against the SAME vectors as the
// API's copy (schema/osquery-policy-vectors.json), so the two cannot drift apart.

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type osqVectors struct {
	Allowed []string   `json:"allowed"`
	Refused [][]string `json:"refused"`
}

func loadOsqVectors(t *testing.T) osqVectors {
	t.Helper()
	raw, err := os.ReadFile("../schema/osquery-policy-vectors.json")
	if err != nil {
		t.Fatalf("shared vectors: %v", err)
	}
	var v osqVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestOsqueryPolicyAllowsReadOnlyInventory(t *testing.T) {
	for _, q := range loadOsqVectors(t).Allowed {
		if err := checkOsquery(q); err != nil {
			t.Errorf("should be allowed: %q\n  refused: %v", q, err)
		}
	}
}

func TestOsqueryPolicyRefusesEverythingElse(t *testing.T) {
	for _, c := range loadOsqVectors(t).Refused {
		q, want := c[0], c[1]
		err := checkOsquery(q)
		if err == nil {
			t.Errorf("should be refused: %q", q)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q refused for the wrong reason: %v (want %q)", q, err, want)
		}
	}
}

func TestRefusedHuntReturnsAReasonInsteadOfRunning(t *testing.T) {
	rows, problem := collectOsquery("SELECT * FROM curl WHERE url = 'http://evil.example/'")
	if len(rows) != 0 || !strings.Contains(problem, "curl") || !strings.Contains(problem, "policy") {
		t.Fatalf("expected a refusal naming curl, got %v, %q", rows, problem)
	}
}
