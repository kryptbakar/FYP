#!/usr/bin/env bash
# Fire drills on the running stack: how long from an event on a host to a block in its firewall?
# Three drills in a row on one agent. Each blocks an address that belongs to nobody (192.0.2.x) for
# one minute, over the same path as a real attack (docs/AUTONOMOUS-DEFENSE.md).
#
# Usage: bash scripts/lab/defense-drill.sh <folder for the results> [agent id]
#   VYREX_API    where the API answers (default http://127.0.0.1:8000)
#   VYREX_TOKEN  an administrator's session token, if sign-in is on
#   DRILLS       how many (default 3)
set -euo pipefail
OUT="${1:?usage: defense-drill.sh <folder for the results> [agent id]}"
AGENT="${2:-}"
cd "$(dirname "$0")/../.."
mkdir -p "$OUT"
exec "${LAB_PYTHON:-python3}" - "$OUT" "$AGENT" <<'PY'
import json
import os
import statistics
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, "scripts/lab")
from measure import record

out, agent = sys.argv[1], sys.argv[2]
api, token = os.getenv("VYREX_API", "http://127.0.0.1:8000").rstrip("/"), os.getenv("VYREX_TOKEN", "")
wanted = int(os.getenv("DRILLS", "3"))


def call(method, path, body=None):
    req = urllib.request.Request(api + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"} | ({"Authorization": f"Bearer {token}"} if token else {}))
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read())
        except ValueError:
            return e.code, {}


def need(method, path, body=None):
    code, answer = call(method, path, body)
    if code != 200:
        sys.exit(f"{method} {path}: {code} {answer.get('detail', '') if isinstance(answer, dict) else ''}")
    return answer


# The detection worker and the agent need a moment after a start.
for _ in range(30):
    health = need("GET", "/defense/health")
    wrong = [c for c in health["checks"] if c["needed"] and not c["ok"]]
    if not wrong:
        break
    time.sleep(4)
for c in health["checks"]:
    print(("ok   " if c["ok"] else "NO   " if c["needed"] else "-    ") + c["name"] + ": " + c["text"])
if wrong:
    record(out, {"drills_passed": 0, "event_to_block_s": None, "slowest_s": None})
    sys.exit("The chain is not ready, so no drill was started.")
here = [a["agent_id"] for a in health["agents"] if a["here"]]
agent = agent or here[0]

times, ended = [], []
for n in range(wanted):
    for _ in range(30):                       # one drill per host every 90 seconds
        code, started = call("POST", "/defense/drill", {"agent_id": agent})
        if code != 409 or "already running" not in str(started.get("detail")):
            break
        time.sleep(5)
    if code != 200:
        sys.exit(f"the drill could not start: {code} {started.get('detail', '')}")
    until, seen = time.monotonic() + 150, {}
    while time.monotonic() < until:
        seen = next((d for d in need("GET", "/defense/drills") if d["id"] == started["id"]), {})
        if seen.get("passed") is False or seen.get("stages") and seen["stages"][-1]["at"]:
            break
        time.sleep(1)
    good = seen.get("passed") is True
    over = bool(good and seen["stages"][-1]["at"])
    print(f"drill {n + 1} on {agent}: " + (f"{seen['event_to_action_s']:.1f} s from event to block; the block "
          + ("ended by itself" if over else "has NOT ended yet") if good else f"FAILED: {seen.get('problem') or 'no answer in time'}"), flush=True)
    if good:
        times.append(seen["event_to_action_s"])
        ended.append(over)

record(out, {"drills_passed": len(times), "event_to_block_s": round(statistics.median(times), 2) if times else None,
             "slowest_s": round(max(times), 2) if times else None},
       notes={"event_to_block_s": "median; the event is a marker the agent writes itself"}, counts={"event_to_block_s": len(times)})
sys.exit(0 if len(times) == wanted and all(ended) else 1)
PY
