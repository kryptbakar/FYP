"""Steady telemetry sender for deploy/smoke/k3d-ingest-drain.sh (stdlib only).

Posts envelope-v1 batches to the ingest-edge Service at RATE events/s, as AGENTS agents,
until /tmp/stop exists. Then it waits SETTLE seconds and reads the JetStream stream's message
count from the NATS monitoring port, and prints one JSON summary line:

  accepted  events the edge acknowledged (it acks only after JetStream stored them)
  stored    messages in the TELEMETRY stream
  lost      accepted but not stored (must be 0)
  failed    events in requests that failed (timeout, connection error, 5xx/429); an agent
            keeps those in its spool and re-sends them, so they are delayed, not lost

Every request is also logged as "T <epoch> <events> <accepted> <ok>" so the drill can split
failures by phase.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone

EDGE = os.environ.get("EDGE", "http://soc-vyrex-ingest-edge:8443/v1/telemetry")
MONITOR = os.environ.get("NATS_MONITOR", "http://nats:8222/jsz?streams=true")
RATE = float(os.environ.get("RATE", "200"))
BATCH = int(os.environ.get("BATCH", "20"))
AGENTS = int(os.environ.get("AGENTS", "10"))
THREADS = int(os.environ.get("THREADS", "4"))
SETTLE = float(os.environ.get("SETTLE", "5"))

lock = threading.Lock()
totals = {"sent": 0, "accepted": 0, "failed": 0, "requests": 0, "failed_requests": 0}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def envelope(agent: int, seq: int) -> dict:
    return {"schema_version": "1.0", "event_id": str(uuid.uuid4()), "agent_id": f"drill-{agent:03d}",
            "host": {"host_id": f"drill-h{agent:03d}", "hostname": f"drill-h{agent:03d}"},
            "collected_at": now_iso(), "kind": "system_info",
            "payload": {"metric": "cpu_pct", "value": float(seq % 100)}}


def post(agent: int, seq: int) -> None:
    body = json.dumps([envelope(agent, seq + i) for i in range(BATCH)]).encode()
    req = urllib.request.Request(EDGE, data=body, headers={"content-type": "application/json"})
    accepted, ok = 0, False
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            accepted = int(json.load(r).get("accepted", 0))
            ok = True
    except urllib.error.HTTPError as e:          # 503 may still report a partial accept
        try:
            accepted = int(json.load(e).get("accepted", 0))
        except Exception:
            pass
    except Exception:
        pass
    t = time.time()
    with lock:
        totals["sent"] += BATCH
        totals["requests"] += 1
        totals["accepted"] += accepted
        if not ok:
            totals["failed"] += BATCH - accepted
            totals["failed_requests"] += 1
        print(f"T {t:.3f} {BATCH} {accepted} {int(ok)}", flush=True)


def worker(k: int) -> None:
    interval = BATCH * THREADS / RATE
    n = 0
    start = time.time() + k * interval / THREADS
    while not os.path.exists("/tmp/stop"):
        due = start + n * interval
        d = due - time.time()
        if d > 0:
            time.sleep(d)
        post((k + n * THREADS) % AGENTS, (k + n * THREADS) * BATCH)
        n += 1


def stream_messages() -> int | None:
    try:
        with urllib.request.urlopen(MONITOR, timeout=5) as r:
            doc = json.load(r)
    except Exception:
        return None
    for acct in doc.get("account_details") or []:
        for s in acct.get("stream_detail") or []:
            if s.get("name") == "TELEMETRY":
                return int(s["state"]["messages"])
    return None


threads = [threading.Thread(target=worker, args=(k,), daemon=True) for k in range(THREADS)]
for th in threads:
    th.start()
for th in threads:
    th.join()
time.sleep(SETTLE)
stored = stream_messages()
summary = dict(totals, stored=stored,
               lost=None if stored is None else max(0, totals["accepted"] - stored))
print("SUMMARY " + json.dumps(summary), flush=True)
time.sleep(3600)   # keep the pod (and its log) until the drill reads it
