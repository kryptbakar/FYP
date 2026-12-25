#!/usr/bin/env python3
"""FR-DET-02 re-enactment: a person does five things with USB devices, VYREX has 60 s for each.

    VYREX_API=http://localhost:8000 VYREX_TOKEN=... usb_reenact.py --host HOST_ID --out DIR

Use devices that you own. For the keystroke steps, a Raspberry Pi Pico or similar board that
types a harmless line fast ("echo hello") is enough; this kit ships no payload.
Skipping a step (s) records it as skipped, which never counts as detected.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

LIMIT_S = 60
STEPS = [
    ("storage", "Plug in an ordinary USB stick.", {"dev.usb_storage"}),
    ("storage_again", "Take it out, wait 5 seconds, plug in a DIFFERENT USB stick.", {"dev.usb_storage"}),
    ("keyboard", "Plug in a second, ordinary USB keyboard and type a sentence by hand.", {"dev.new_keyboard"}),
    ("injection", "Plug in the board that types fast.", {"dev.keystroke_injection"}),
    ("composite", "Plug in the board set up as storage AND keyboard in one device.", {"dev.composite_storage_hid"}),
]


def findings(api: str, token: str, host: str) -> dict[int, tuple[str, str]]:
    req = urllib.request.Request(f"{api}/findings?asset_id={host}&limit=500",
                                 headers={"Authorization": f"Bearer {token}"} if token else {})
    with urllib.request.urlopen(req, timeout=10) as r:
        rows = json.load(r)
    return {f["id"]: (f.get("rule_id") or "", str(f.get("last_seen"))) for f in rows if f.get("asset_id") == host}


def watch(fetch, before: dict, want: set[str], limit: float = LIMIT_S, every: float = 1.0, clock=time.monotonic,
          sleep=time.sleep) -> tuple[float | None, list[str]]:
    """Seconds until a wanted finding is new or seen again; plus every other new device rule."""
    t0, others = clock(), set()
    while True:
        now = fetch()
        dt = clock() - t0
        fresh = {i: v for i, v in now.items() if before.get(i) != v}
        others |= {r for r, _ in fresh.values() if r.startswith("dev.") and r not in want}
        if any(r in want for r, _ in fresh.values()):
            return round(dt, 1), sorted(others)
        if dt >= limit:
            return None, sorted(others)
        sleep(every)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    api, token = os.environ.get("VYREX_API", "http://localhost:8000"), os.environ.get("VYREX_TOKEN", "")
    rows = []
    for name, say, want in STEPS:
        before = findings(api, token, a.host)
        if input(f"\n{say}\n  Press Enter at the moment you do it, or s to skip: ").strip().lower() == "s":
            rows.append({"step": name, "skipped": True})
            continue
        secs, others = watch(lambda: findings(api, token, a.host), before, want)
        rows.append({"step": name, "seconds": secs, "also": others})
        print("  detected after", secs, "s" if secs is not None else f"NOT detected in {LIMIT_S} s")
    done = [r for r in rows if not r.get("skipped")]
    hit = [r["seconds"] for r in done if r["seconds"] is not None]
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "usb.json").write_text(json.dumps({"host": a.host, "steps": rows}, indent=1))
    print(f"\nbehaviours={len(done)} detected={len(hit)} slowest_s={max(hit, default=-1)}")
    return 0 if len(done) >= 5 and len(hit) >= 4 else 1


if __name__ == "__main__":
    sys.exit(main())
