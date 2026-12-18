"""FR-DET-02 fixtures: device telemetry -> ATT&CK-mapped findings (no database needed)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import devices  # noqa: E402


def ev(host, action, classes, serial="S1", **kw):
    p = {"action": action, "bus": "usb", "device_id": "1-2", "vendor_id": "05ac", "product_id": "0256",
         "manufacturer": "Test", "product": "Thing", "serial": serial, "classes": classes, **kw}
    return {"host_id": host, "payload": p}


def by_rule(fs):
    return {f["rule_id"]: f for f in fs}


def test_usb_stick_is_one_medium_T1091_finding():
    fs = devices.findings_from([ev("h1", "attached", ["mass_storage"])])
    assert [(f["rule_id"], f["severity"], f["attack"]) for f in fs] == [("dev.usb_storage", "MEDIUM", "T1091")]
    assert fs[0]["domain"] == "endpoint" and fs[0]["source_tool"] == "agent"


def test_plain_keyboard_is_low_context_only():
    fs = devices.findings_from([ev("h1", "attached", ["hid", "hid_keyboard"])])
    assert [(f["rule_id"], f["severity"]) for f in fs] == [("dev.new_keyboard", "LOW")]


def test_badusb_reenactment_composite_then_injection():
    # the lab re-enactment (item 22) in fixture form: a stick that is also a keyboard, which
    # then types a payload 4 ms apart
    rows = [ev("h1", "attached", ["hid_keyboard", "mass_storage"]),
            ev("h1", "keystroke_timing", ["hid_keyboard", "mass_storage"], keys=60, median_gap_ms=4,
               min_gap_ms=3, keys_per_s=250, injection_suspected=True, window_s=30)]
    fs = devices.findings_from(rows)
    assert [f["rule_id"] for f in fs] == ["dev.keystroke_injection", "dev.composite_storage_hid",
                                          "dev.usb_storage", "dev.new_keyboard"]
    inj = by_rule(fs)["dev.keystroke_injection"]
    assert (inj["severity"], inj["attack"]) == ("CRITICAL", "T1200")
    assert inj["evidence"]["timing"]["median_gap_ms"] == 4 and "60 keys" in inj["title"]
    assert by_rule(fs)["dev.composite_storage_hid"]["severity"] == "HIGH"


def test_human_typing_on_a_new_keyboard_raises_nothing_more():
    rows = [ev("h1", "attached", ["hid_keyboard"]),
            ev("h1", "keystroke_timing", ["hid_keyboard"], keys=80, median_gap_ms=140, min_gap_ms=70,
               injection_suspected=False, window_s=30)]
    assert [f["rule_id"] for f in devices.findings_from(rows)] == ["dev.new_keyboard"]


def test_replug_and_detach_do_not_duplicate_and_hosts_stay_separate():
    rows = [ev("h1", "attached", ["mass_storage"]), ev("h1", "detached", ["mass_storage"]),
            ev("h1", "attached", ["mass_storage"]), ev("h2", "attached", ["mass_storage"]),
            ev("h1", "attached", ["mass_storage"], serial="S2")]
    fs = devices.findings_from(rows)
    assert len(fs) == 3                                   # h1/S1, h1/S2, h2/S1
    assert len({f["fingerprint"] for f in fs}) == 3


def test_no_key_content_reaches_a_finding():
    rows = [ev("h1", "keystroke_timing", ["hid_keyboard"], keys=60, median_gap_ms=4, min_gap_ms=3,
               injection_suspected=True, window_s=30, codes=[30, 31])]
    f = devices.findings_from(rows)[0]
    assert "codes" not in str(f["evidence"]) and "30, 31" not in f["description"]
