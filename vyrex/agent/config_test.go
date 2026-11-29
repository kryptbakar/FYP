package main

import "testing"

// The command/hunt channel uses the agent's OWN credential when one is configured, and
// falls back to the fleet token only when it is not (which the API accepts only for agents
// that were never enrolled, and never in production).
func TestAPITokenPrefersThePerAgentCredential(t *testing.T) {
	t.Setenv("INGEST_AGENT_TOKEN", "fleet")
	t.Setenv("AGENT_API_TOKEN", "vxa_own")
	if c := loadConfig(); c.APIToken != "vxa_own" || c.AgentToken != "fleet" {
		t.Fatalf("api=%q ingest=%q", c.APIToken, c.AgentToken)
	}
	t.Setenv("AGENT_API_TOKEN", "")
	if c := loadConfig(); c.APIToken != "fleet" {
		t.Fatalf("fallback: api=%q", c.APIToken)
	}
}
