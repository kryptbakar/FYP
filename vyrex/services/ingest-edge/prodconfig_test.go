package main

import "testing"

// Review fix D1.5: production must not start on a placeholder agent token.
func TestProductionRefusesPlaceholderAgentTokens(t *testing.T) {
	for _, tok := range []string{"", "change_me_agent_token", "CHANGE_ME", "short-token"} {
		if insecureProductionConfig("production", config{agentToken: tok}) == "" {
			t.Errorf("production accepted agent token %q", tok)
		}
	}
	if r := insecureProductionConfig("production", config{agentToken: "a-real-random-token-of-plenty-length",
		natsCA: "/certs/ca.crt"}); r != "" {
		t.Errorf("a strong token was refused: %s", r)
	}
}

func TestDevelopmentIsUnaffected(t *testing.T) {
	if insecureProductionConfig("development", config{agentToken: "change_me_agent_token"}) != "" {
		t.Error("development must keep working with the demo token")
	}
}

// Per-service broker users (deploy/nats/nats.conf): production must not run on the
// compose default broker password either.
func TestProductionRefusesAPlaceholderBrokerPassword(t *testing.T) {
	strong := "a-real-random-token-of-plenty-length"
	for _, u := range []string{"nats://ingest-edge:change_me_nats_edge@nats:4222", "nats://ingest-edge:@nats:4222"} {
		if insecureProductionConfig("production", config{agentToken: strong, natsURL: u}) == "" {
			t.Errorf("production accepted broker URL %q", u)
		}
	}
	if r := insecureProductionConfig("production", config{agentToken: strong,
		natsURL: "tls://ingest-edge:Xk29fQ7w-random@nats:4222", natsCA: "/certs/ca.crt"}); r != "" {
		t.Errorf("a real broker password was refused: %s", r)
	}
}
