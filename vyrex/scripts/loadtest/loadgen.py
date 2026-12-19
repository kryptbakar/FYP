"""NFR-PERF-08: drive the isolated pipeline (docker-compose.loadtest.yml) at stepped rates and
measure end-to-end latency, loss and memory.

    python scripts/loadtest/loadgen.py steps --rates 100,250,500,1000 --seconds 30 --out DIR
    python scripts/loadtest/loadgen.py soak --rate 250 --minutes 60 --out DIR

End-to-end = from the envelope's collected_at (stamped by the generator just before the POST)
to the moment the worker's row landed in TimescaleDB (stored_at, a column with a
clock_timestamp() default that exists only in the throwaway load-test database). Generator,
edge and database share one clock (one machine). Lost = accepted by the edge but never
stored. Memory = docker stats of the three pipeline containers.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
import psycopg

EDGE = os.getenv("LOAD_EDGE", "http://127.0.0.1:18443/v1/telemetry")
DSN = os.getenv("LOAD_DSN", "host=127.0.0.1 port=5433 dbname=vyrex_load_test user=soc")
BATCH = int(os.getenv("LOAD_BATCH", "50"))
AGENTS = int(os.getenv("LOAD_AGENTS", "20"))
CONTAINERS = ["vyrexload-lnats-1", "vyrexload-ledge-1", "vyrexload-lworkers-1"]


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def envelope(tag: str, agent: int, seq: int) -> dict:
    return {"schema_version": "1.0", "event_id": str(uuid.uuid4()), "agent_id": f"load-{agent:03d}",
            "host": {"host_id": f"{tag}-h{agent:03d}", "hostname": f"{tag}-h{agent:03d}"},
            "collected_at": now_iso(), "kind": "system_info",
            "payload": {"metric": "cpu_pct", "value": float(seq % 100)}}


async def drive(tag: str, rate: float, seconds: float) -> dict:
    """Send `rate` envelopes/s for `seconds`, as AGENTS agents posting BATCH-sized batches."""
    per_req = BATCH
    interval = per_req / rate                      # seconds between requests, all agents together
    sent = accepted = rejected = errors = 0
    lat = []
    async with httpx.AsyncClient(timeout=10, limits=httpx.Limits(max_connections=64)) as client:
        start = time.perf_counter()
        n = 0
        tasks = set()

        async def one(k: int):
            nonlocal sent, accepted, rejected, errors
            agent = k % AGENTS
            body = [envelope(tag, agent, k * per_req + i) for i in range(per_req)]
            t0 = time.perf_counter()
            try:
                r = await client.post(EDGE, json=body)
                res = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
                accepted += int(res.get("accepted", 0))
                rejected += int(res.get("rejected", 0)) + int(res.get("retryable", 0))
                if r.status_code >= 500 or r.status_code == 429:
                    errors += 1
            except httpx.HTTPError:
                errors += 1
            sent += per_req
            lat.append(time.perf_counter() - t0)

        while True:
            due = start + n * interval
            if due - start >= seconds:
                break
            delay = due - time.perf_counter()
            if delay > 0:
                await asyncio.sleep(delay)
            t = asyncio.create_task(one(n))
            tasks.add(t)
            t.add_done_callback(tasks.discard)
            n += 1
        await asyncio.gather(*tasks)
        took = time.perf_counter() - start
    lat.sort()
    return {"tag": tag, "target_rate": rate, "seconds": round(took, 1), "sent": sent, "accepted": accepted,
            "rejected": rejected, "request_errors": errors, "achieved_rate": round(sent / took, 1),
            "http_p95_ms": round(1000 * lat[int(0.95 * (len(lat) - 1))], 1) if lat else None}


def measure(tag: str, accepted: int, drain_s: float = 60) -> dict:
    """Wait until every accepted envelope is stored (or drain_s passes), then the latencies."""
    q = """SELECT count(*),
                  percentile_cont(0.5)  WITHIN GROUP (ORDER BY extract(epoch FROM stored_at - collected_at)),
                  percentile_cont(0.95) WITHIN GROUP (ORDER BY extract(epoch FROM stored_at - collected_at)),
                  percentile_cont(0.99) WITHIN GROUP (ORDER BY extract(epoch FROM stored_at - collected_at)),
                  max(extract(epoch FROM stored_at - collected_at)),
                  percentile_cont(0.95) WITHIN GROUP (ORDER BY extract(epoch FROM ingested_at - collected_at)),
                  percentile_cont(0.95) WITHIN GROUP (ORDER BY extract(epoch FROM stored_at - ingested_at))
             FROM telemetry_raw WHERE host_id LIKE %s"""
    deadline = time.time() + drain_s
    with psycopg.connect(DSN, autocommit=True) as c:
        while True:
            row = c.execute(q, (tag + "-%",)).fetchone()
            if row[0] >= accepted or time.time() > deadline:
                break
            time.sleep(1)
    stored = int(row[0])
    ms = lambda x: None if x is None else round(1000 * float(x), 1)  # noqa: E731
    return {"stored": stored, "lost": accepted - stored, "e2e_p50_ms": ms(row[1]), "e2e_p95_ms": ms(row[2]),
            "e2e_p99_ms": ms(row[3]), "e2e_max_ms": ms(row[4]), "edge_p95_ms": ms(row[5]),
            "broker_store_p95_ms": ms(row[6])}


UNITS = {"B": 1 / 2**20, "KiB": 1 / 1024, "MiB": 1.0, "GiB": 1024.0}


def to_mb(v: str) -> float:
    v = v.strip()
    for u in ("KiB", "MiB", "GiB", "B"):
        if v.endswith(u):
            return round(float(v[: -len(u)]) * UNITS[u], 1)
    return float("nan")


def mem_mb() -> dict:
    out = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}}", *CONTAINERS],
                         capture_output=True, text=True).stdout
    return {line.split(" ", 1)[0]: to_mb(line.split(" ", 1)[1].split("/")[0]) for line in out.splitlines() if " " in line}


def cmd_steps(a) -> None:
    out = []
    for r in [float(x) for x in a.rates.split(",")]:
        tag = f"s{int(r)}-{uuid.uuid4().hex[:6]}"
        d = asyncio.run(drive(tag, r, a.seconds))
        d.update(measure(tag, d["accepted"]))
        d["memory_mb"] = mem_mb()
        print(json.dumps(d), flush=True)
        out.append(d)
        time.sleep(5)
    Path(a.out).mkdir(parents=True, exist_ok=True)
    (Path(a.out) / "steps.json").write_text(json.dumps(out, indent=1))


def recount(rows: list[dict], count, settle_s: float = 120, pause_s: float = 5) -> list[dict]:
    """Final verdict on every chunk, once the pipeline has drained.

    During a soak each chunk is counted after at most 30 s, so that the next minute can start.
    An event still queued in the broker then is LATE, not lost. `count(tag)` returns the rows
    stored for a chunk; chunks that are short are polled until they are whole or `settle_s`
    has passed. Each chunk gets `stored` and `lost` from this count, and `late` = events that
    arrived after its own 30 s count."""
    deadline = time.time() + settle_s
    for r in rows:
        first = r["stored"]
        final = count(r["tag"])
        while final < r["accepted"] and time.time() < deadline:
            time.sleep(pause_s)
            final = count(r["tag"])
        r.update(stored=final, late=final - first, lost=r["accepted"] - final)
    return rows


def _count_stored(tag: str) -> int:
    with psycopg.connect(DSN, autocommit=True) as c:
        return int(c.execute("SELECT count(*) FROM telemetry_raw WHERE host_id LIKE %s", (tag + "-%",)).fetchone()[0])


def _save_soak(out: str, rows: list[dict]) -> None:
    Path(out).mkdir(parents=True, exist_ok=True)
    (Path(out) / "soak.json").write_text(json.dumps(rows, indent=1))


def cmd_soak(a) -> None:
    rows, end = [], time.time() + a.minutes * 60
    k = 0
    while time.time() < end:
        tag = f"soak{k:03d}-{uuid.uuid4().hex[:6]}"
        d = asyncio.run(drive(tag, a.rate, a.chunk))
        d.update(measure(tag, d["accepted"], drain_s=30))
        d["memory_mb"] = mem_mb()
        d["t_min"] = round((a.minutes * 60 - (end - time.time())) / 60, 1)
        # In the log, `lost` is "not stored within 30 s"; the recount below decides late or lost.
        print(json.dumps(d), flush=True)
        rows.append(d)
        _save_soak(a.out, rows)     # after every chunk: a run that is cut keeps its results
        k += 1
    _save_soak(a.out, recount(rows, _count_stored))
    print(f"recount: late={sum(r['late'] for r in rows)} lost={sum(r['lost'] for r in rows)}", flush=True)


def cmd_recount(a) -> None:
    """Recount a soak from its log, for a run that was cut before its own recount."""
    rows = [json.loads(line) for line in Path(a.log).read_text().splitlines() if line.startswith("{")]
    _save_soak(a.out, recount(rows, _count_stored, settle_s=0))
    print(f"recount: chunks={len(rows)} late={sum(r['late'] for r in rows)} lost={sum(r['lost'] for r in rows)}")


def main() -> None:
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("steps"); s.add_argument("--rates", default="100,250,500,750,1000")
    s.add_argument("--seconds", type=float, default=30); s.add_argument("--out", required=True)
    k = sp.add_parser("soak"); k.add_argument("--rate", type=float, required=True)
    k.add_argument("--minutes", type=float, default=60); k.add_argument("--chunk", type=float, default=60)
    k.add_argument("--out", required=True)
    r = sp.add_parser("recount"); r.add_argument("log"); r.add_argument("--out", required=True)
    a = ap.parse_args()
    {"steps": cmd_steps, "soak": cmd_soak, "recount": cmd_recount}[a.cmd](a)


if __name__ == "__main__":
    main()
