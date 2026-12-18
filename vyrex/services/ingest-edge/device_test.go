package main

import (
	"fmt"
	"testing"
)

// FR-DET-02: the agent's device_event passes the schema, and a payload carrying key content
// does not (additionalProperties: false), so key strokes cannot reach storage even from a
// modified agent.
func deviceEnvelope(i int, extra string) string {
	return fmt.Sprintf(`{"schema_version":"1.0","event_id":"00000000-0000-4000-8000-%012d",
	  "agent_id":"agent-001","host":{"host_id":"h","hostname":"h"},
	  "collected_at":"2026-12-18T10:00:00Z","kind":"device_event",
	  "payload":{"action":"keystroke_timing","bus":"usb","device_id":"1-2","vendor_id":"05ac",
	    "product_id":"0256","classes":["hid_keyboard","mass_storage"],"keys":60,
	    "median_gap_ms":4,"min_gap_ms":4,"keys_per_s":250,"injection_suspected":true,
	    "input_node":"event9","window_s":30%s}}`, i, extra)
}

func TestDeviceEventIsAccepted(t *testing.T) {
	code, res, _ := post(t, &fakeJS{}, deviceEnvelope(1, ""))
	if code != 200 || res.Accepted != 1 {
		t.Fatalf("device_event refused: %d %+v", code, res)
	}
}

func TestDeviceEventWithKeyContentIsRejected(t *testing.T) {
	code, res, _ := post(t, &fakeJS{}, deviceEnvelope(2, `,"codes":[30,31,32]`))
	if code != 400 || res.Rejected != 1 {
		t.Fatalf("key content accepted: %d %+v", code, res)
	}
}
