"""FR-DET-02: removable media and keystroke injection -> ATT&CK-mapped findings.

The agent's device collector (agent/col_device.go) emits `device_event` telemetry: a USB
device attached or detached, with the class of each interface, and for a newly attached
keyboard the TIMING of its key presses (never their content). This turns the recent events
into findings:

| rule_id                     | when                                                     | severity | ATT&CK |
|-----------------------------|----------------------------------------------------------|----------|--------|
| dev.keystroke_injection     | a new keyboard typed >= 15 keys with a median gap < 25 ms | CRITICAL | T1200  |
| dev.composite_storage_hid   | one device is BOTH storage and a keyboard (BadUSB shape)   | HIGH     | T1200  |
| dev.usb_storage             | USB mass storage attached                                 | MEDIUM   | T1091  |
| dev.new_keyboard            | a keyboard attached (normal on its own: context)          | LOW      | T1200  |

T1200 Hardware Additions covers a device introduced to gain access (a keystroke injector
types its payload as the logged-in user; the commands it runs are T1059, which the agent's
process telemetry sees separately). T1091 Replication Through Removable Media is the
technique ATT&CK lists for storage; exfiltration to it (T1052.001) needs file-level evidence
this event does not carry, so it is named in the description, not claimed.

One finding per host + device (vendor:product:serial) + rule; a re-plug updates last_seen.
"""
from __future__ import annotations

import logging

import db

log = logging.getLogger("intel.devices")

RULES = {
    "dev.keystroke_injection": ("CRITICAL", "T1200"),
    "dev.composite_storage_hid": ("HIGH", "T1200"),
    "dev.usb_storage": ("MEDIUM", "T1091"),
    "dev.new_keyboard": ("LOW", "T1200"),
}


def _name(p: dict) -> str:
    who = " ".join(x for x in (p.get("manufacturer"), p.get("product")) if x) or "unnamed device"
    return f"{who} ({p.get('vendor_id', '?')}:{p.get('product_id', '?')})"


def _device_key(p: dict) -> str:
    return f"{p.get('vendor_id')}:{p.get('product_id')}:{p.get('serial') or p.get('device_id')}"


def findings_from(rows: list[dict]) -> list[dict]:
    """Pure: telemetry rows (host_id, payload) -> finding dicts, most severe per device first."""
    out: dict[tuple, dict] = {}

    def add(host: str, p: dict, rule: str, title: str, desc: str, extra: dict | None = None):
        sev, tech = RULES[rule]
        key = (host, _device_key(p), rule)
        ev = {"device": {k: p.get(k) for k in ("device_id", "vendor_id", "product_id", "manufacturer",
                                               "product", "serial", "classes")}, **(extra or {})}
        out[key] = {
            "asset_id": host, "domain": "endpoint", "rule_id": rule, "title": title, "description": desc,
            "severity": sev, "attack": tech, "source_tool": "agent", "raw_ref": _device_key(p),
            "dedup_key": db.fp(host, rule, _device_key(p)),
            "fingerprint": db.fp("agent", host, "endpoint", rule, _device_key(p)),
            "evidence": ev,
        }

    for r in rows:
        p, host = r.get("payload") or {}, r.get("host_id")
        if not host:
            continue
        classes = set(p.get("classes") or [])
        act = p.get("action")
        if act == "attached":
            if {"mass_storage", "hid_keyboard"} <= classes:
                add(host, p, "dev.composite_storage_hid", f"USB device is both storage and a keyboard: {_name(p)}",
                    "One USB device presents a mass-storage AND a keyboard interface. Legitimate devices "
                    "rarely do; keystroke injectors (BadUSB) commonly do. Check who plugged it in.")
            if "mass_storage" in classes:
                add(host, p, "dev.usb_storage", f"USB storage attached: {_name(p)}",
                    "Removable storage was attached (T1091). Data copied to it would be exfiltration over "
                    "a physical medium (T1052.001); this event alone does not show a copy.")
            if "hid_keyboard" in classes:
                add(host, p, "dev.new_keyboard", f"New keyboard attached: {_name(p)}",
                    "A keyboard was attached. On its own this is normal; it is context for a "
                    "keystroke-injection finding on the same device.")
        elif act == "keystroke_timing" and p.get("injection_suspected"):
            add(host, p, "dev.keystroke_injection",
                f"Keystroke injection suspected: {_name(p)} typed {p.get('keys')} keys "
                f"at a median {p.get('median_gap_ms')} ms apart",
                f"A newly attached keyboard pressed {p.get('keys')} keys within {p.get('window_s')} s with a "
                f"median gap of {p.get('median_gap_ms')} ms (min {p.get('min_gap_ms')} ms). People rarely "
                "sustain gaps under 60 ms; injection tools type a payload a few ms apart. Only timing "
                "was recorded, never key content. Look at what ran on the host in that window.",
                {"timing": {k: p.get(k) for k in ("keys", "median_gap_ms", "min_gap_ms", "keys_per_s", "window_s")}})
    order = {r: i for i, r in enumerate(RULES)}
    return sorted(out.values(), key=lambda f: (f["asset_id"], order[f["rule_id"]]))


def recent_rows(ts, window: str = "7 days", limit: int = 5000) -> list[dict]:
    with ts.cursor() as cur:
        cur.execute("""SELECT host_id, payload FROM telemetry_raw
                       WHERE kind = 'device_event' AND ingested_at > now() - %s::interval
                       ORDER BY ingested_at LIMIT %s""", (window, limit))
        return cur.fetchall()


def run(pg, ts) -> int:
    fs = findings_from(recent_rows(ts))
    for f in fs:
        db.ensure_asset(pg, f["asset_id"])
        db.upsert_finding(pg, f)
    log.info("devices: %d removable-media / keystroke-injection finding(s)", len(fs))
    return len(fs)
