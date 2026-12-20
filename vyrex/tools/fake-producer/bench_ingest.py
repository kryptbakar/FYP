"""Sustained ingest throughput, measured end to end (benchmark B1 in docs/BENCHMARKS.md).

Sends N envelopes through the real path an agent uses (mTLS + bearer token to ingest-edge,
JSON-schema check, publish to NATS JetStream), as fast as the edge accepts them, then waits
until the workers have stored every accepted envelope in TimescaleDB. It reports:

  edge rate    envelopes per second accepted by ingest-edge
  stored rate  envelopes per second from the first send until the LAST row was stored
               (the number that matters: the pipeline's sustained capacity)
  drain lag    how long after the last send the workers caught up (queueing under load)

Back-pressure is honoured the way the agent honours it: 429 and 503 are retried with
backoff (and Retry-After when given), and counted.

Every envelope carries one labelled host id (host-bench-<run>), so a run never mixes with
real hosts and can be removed afterwards with --cleanup (TimescaleDB rows and OpenSearch
documents of that host only). Pause enrichment during a run, or it will assess the bench
host like any other.

    docker compose --profile tools run --rm --entrypoint python fake-producer \
        bench_ingest.py --count 50000 --batch 200 --cleanup
"""
from __future__ import annotations

import argparse
import json
import os
import ssl
import ssl
import time
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import psycopg

from produce import build_client, make_envelope


def ts_dsn() -> str:
    return os.getenv("TIMESCALE_DSN") or (
        f"postgresql://{os.getenv('TIMESCALE_USER', 'soc')}:{os.getenv('TIMESCALE_PASSWORD', 'soc')}"
        f"@{os.getenv('TIMESCALE_HOST', 'timescaledb')}:5432/{os.getenv('TIMESCALE_DB', 'soc_telemetry')}")


def post_batch(client: httpx.Client, url: str, batch: list[dict], headers: dict, stats: dict) -> None:
    delay = 0.05
    while True:
        r = client.post(url, json=batch, headers=headers)
        if r.status_code in (429, 503):
            stats["throttled"] += 1
            wait = r.headers.get("Retry-After")
            time.sleep(float(wait) if wait else delay)
            delay = min(delay * 2, 2.0)
            continue
        r.raise_for_status()
        body = r.json()
        stats["accepted"] += body.get("accepted", 0)
        stats["rejected"] += body.get("rejected", 0)
        return


def os_client() -> httpx.Client:
    """OpenSearch as the platform reaches it: plain HTTP on the laptop stack, verified HTTPS with
    a login in production (OPENSEARCH_CA_FILE / _USER / _PASSWORD)."""
    ca, user = os.getenv("OPENSEARCH_CA_FILE", ""), os.getenv("OPENSEARCH_USER", "")
    return httpx.Client(verify=ssl.create_default_context(cafile=ca) if ca else True,
                        auth=(user, os.getenv("OPENSEARCH_PASSWORD", "")) if user else None)


def stored(conn, host_id: str, since: datetime) -> int:
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM telemetry_raw WHERE ingested_at >= %s AND host_id = %s",
                    (since, host_id))
        return int(cur.fetchone()[0])


def cleanup(conn, host_id: str, os_url: str, os_index: str, expect: int | None = None,
            wait: float = 120.0) -> dict:
    """Remove one bench host's telemetry from both stores.

    The worker writes each batch to TimescaleDB and THEN to OpenSearch, so "every row is in
    TimescaleDB" does not yet mean every document is in OpenSearch. A first version deleted
    at that moment and left 5,463 documents behind across a benchmark session. Now it waits
    (up to `wait` s) until OpenSearch holds `expect` documents for the host, deletes, and
    repeats until a count of the host returns 0."""
    query = {"query": {"term": {"host.host_id": host_id}}}

    http = os_client()

    def os_count() -> int:
        r = http.post(f"{os_url}/{os_index}/_count", json=query, timeout=60)
        r.raise_for_status()
        return int(r.json().get("count", 0))

    docs = 0
    try:
        deadline = time.monotonic() + wait
        if expect:
            http.post(f"{os_url}/{os_index}/_refresh", timeout=60)
            while os_count() < expect and time.monotonic() < deadline:
                time.sleep(0.5)
                http.post(f"{os_url}/{os_index}/_refresh", timeout=60)
        for _ in range(10):
            r = http.post(f"{os_url}/{os_index}/_delete_by_query?refresh=true&conflicts=proceed",
                           json=query, timeout=300)
            r.raise_for_status()
            docs += int(r.json().get("deleted", 0))
            if os_count() == 0:
                break
            time.sleep(1.0)
    except httpx.HTTPError as e:
        print(f"  opensearch cleanup failed: {e}")
    with conn.cursor() as cur:
        cur.execute("DELETE FROM telemetry_raw WHERE host_id = %s", (host_id,))
        rows = cur.rowcount
    return {"timescale_rows_deleted": rows, "opensearch_docs_deleted": docs}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default=os.getenv("INGEST_URL", "https://ingest-edge:8443/v1/telemetry"))
    ap.add_argument("--agent-id", default=os.getenv("AGENT_ID", "agent-001"))
    ap.add_argument("--host-id", default=f"host-bench-{uuid.uuid4().hex[:8]}")
    ap.add_argument("--token", default=os.getenv("INGEST_AGENT_TOKEN", ""))
    ap.add_argument("--ca", default=os.getenv("CA_CERT", "/certs/ca.crt"))
    ap.add_argument("--client-cert", default=os.getenv("CLIENT_CERT", "/certs/agent-001.crt"))
    ap.add_argument("--client-key", default=os.getenv("CLIENT_KEY", "/certs/agent-001.key"))
    ap.add_argument("--count", type=int, default=50000)
    ap.add_argument("--batch", type=int, default=200)
    ap.add_argument("--timeout", type=float, default=600.0, help="max seconds to wait for the drain")
    ap.add_argument("--cleanup", action="store_true", help="delete this run's telemetry afterwards")
    ap.add_argument("--os-url", default=os.getenv("OPENSEARCH_URL", "http://opensearch:9200"))
    ap.add_argument("--os-index", default=os.getenv("OPENSEARCH_INDEX", "telemetry-v1"))
    ap.add_argument("--json", action="store_true", help="print the result as one JSON line too")
    args = ap.parse_args()

    headers = {"Content-Type": "application/json"}
    if args.token:
        headers["Authorization"] = f"Bearer {args.token}"
    client = build_client(args)
    conn = psycopg.connect(ts_dsn(), autocommit=True)
    since = datetime.now(timezone.utc) - timedelta(seconds=5)
    stats = {"accepted": 0, "rejected": 0, "throttled": 0}

    t0 = time.perf_counter()
    batch: list[dict] = []
    for _ in range(args.count):
        batch.append(make_envelope(args.agent_id, args.host_id, "bench"))
        if len(batch) >= args.batch:
            post_batch(client, args.url, batch, headers, stats)
            batch = []
    if batch:
        post_batch(client, args.url, batch, headers, stats)
    t_sent = time.perf_counter()

    n_stored, t_done = 0, None
    while time.perf_counter() - t_sent < args.timeout:
        n_stored = stored(conn, args.host_id, since)
        if n_stored >= stats["accepted"]:
            t_done = time.perf_counter()
            break
        time.sleep(0.25)
    client.close()

    send_s = t_sent - t0
    out = {"host_id": args.host_id, "count": args.count, "batch": args.batch, **stats,
           "stored": n_stored, "send_seconds": round(send_s, 2),
           "edge_rate_per_s": round(stats["accepted"] / send_s, 1) if send_s else None}
    if t_done is not None:
        total_s = t_done - t0
        out.update({"stored_rate_per_s": round(n_stored / total_s, 1), "drain_lag_seconds": round(t_done - t_sent, 2),
                    "end_to_end_seconds": round(total_s, 2), "lost": stats["accepted"] - n_stored})
    else:
        out.update({"stored_rate_per_s": None, "drain_lag_seconds": None,
                    "note": f"not drained within {args.timeout:.0f}s ({n_stored}/{stats['accepted']} stored)"})
    print(f"sent {args.count} in batches of {args.batch}: accepted {stats['accepted']}, rejected "
          f"{stats['rejected']}, throttled {stats['throttled']} | edge {out['edge_rate_per_s']}/s | "
          f"stored {n_stored} | end-to-end {out.get('stored_rate_per_s')}/s | drain lag {out.get('drain_lag_seconds')} s")
    if args.cleanup:
        out["cleanup"] = cleanup(conn, args.host_id, args.os_url, args.os_index, expect=stats["accepted"])
        print(f"cleanup: {out['cleanup']}")
    conn.close()
    if args.json:
        print("RESULT " + json.dumps(out))


if __name__ == "__main__":
    main()
