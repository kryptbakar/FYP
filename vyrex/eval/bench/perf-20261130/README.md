# Performance run, 2026-11-30 (raw outputs behind docs/BENCHMARKS.md §4)

Environment: Apple M3, 8 GB RAM, Docker VM 5.1 GB / 8 vCPUs, amd64 images under emulation,
commit `21ffd78` plus the round-16 changes. Enrichment paused during ingest runs. Every run
used a labelled host id `host-bench-*` and deleted its telemetry afterwards.

| File | Contents |
|---|---|
| `b1.txt` | B1 throughput: 3 runs each at 5k and 50k, 1 run at 200k (`bench_ingest.py --json`), one worker, BEFORE the fetch fix |
| `scale.txt` | 50k runs with 1, 2 and 3 worker replicas, AFTER the fetch fix, plus CPU/memory after each |
| `b2.txt` | B2 latency BEFORE the fetch fix: idle (200 probes) and under a concurrent 50k run (100 probes) |
| `b2-after-fix.txt` | B2 idle latency AFTER the fetch fix (200 probes) |
| `b3-summary.json` | k6 summary, 20 VUs / 60 s, BEFORE the API connection pool |
| `b3-pool-summary.json` | the same AFTER the pool |
| `b4.txt` | `docker stats` at rest, twice during a 50k run, and after |
| `b5.txt` | wall times: `risk-engine score` ×3 (1,068 findings) and `exploit-predict` (431,602 CVEs) |

Cleanup check after the session: 0 bench rows in TimescaleDB, 0 bench assets or findings in
Postgres. OpenSearch held 5,463 bench documents, because the first cleanup ran before the
last batches were indexed. They were deleted, and `bench_ingest.cleanup` now waits for
OpenSearch to hold every document before it deletes; a 20k run verified it (0 left).

## Database recreate (found by `make demo`, 2026-12-01)

`make demo`'s first run failed: after it recreated the Postgres container (pinned image
name), the API's pooled connections pointed at a peer that no longer existed and the first
request timed out (`PoolTimeout`, HTTP 500). Probe: recreate Postgres, then call
`/compliance/summary` once a second for 90 s.

| | Failed requests | First success after the recreate |
|---|---|---|
| Pool without dead-peer detection | 1 (a 10 s hang, then HTTP 500) | 18 s |
| Pool with keepalives + `tcp_user_timeout` (`API_DB_CONN_OPTS`) | 0 | 1 s |
| Same, repeated | 0 | 3 s |

After the fix `make demo` passed end to end in 118 s.
