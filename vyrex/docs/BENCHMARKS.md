# Performance benchmarks — methodology & results

Air-gapped buyers and FYP examiners both ask the same three questions: *how many
events per second can it ingest, how long until an event is queryable, and what
does it cost in hardware?* This document is the protocol for answering them with
numbers, plus the result tables. **Every number in §4 must come from a recorded
run** — rerun the harness and update the tables rather than estimating.

All harnesses are in-repo and containerised; nothing here needs internet access.

## 1. Test environment (record before every run)

| Item | Value (fill in per run) |
|---|---|
| Host CPU / cores | e.g. Ryzen 7 5800H, 8c/16t |
| RAM | e.g. 32 GB |
| Disk | e.g. NVMe SSD (model) |
| OS / kernel | e.g. Ubuntu 22.04, 6.8 |
| Docker / Compose version | |
| VYREX git commit | `git rev-parse --short HEAD` |
| Stack profile | core only / core+sensors / … |

Benchmarks are meaningless without this table — two runs are only comparable on
the same row values.

## 2. Harnesses

| # | Path measured | Command | Metric produced |
|---|---|---|---|
| B1 | Ingest throughput: `ingest-edge → JetStream → workers → TimescaleDB/OpenSearch` | `make bench-ingest N=50000` | envelopes/sec sustained (printed by the producer) |
| B2 | End-to-end ingest latency (same path, per event) | `make bench-e2e P=200` | p50 / p95 / p99 / max ms (printed by the probe) |
| B3 | API read path under analyst load | `make loadtest` (k6, thresholds: p95 < 400 ms, errors < 1%) | pass/fail gate + p95 per endpoint |
| B4 | Resource footprint at rest and under B1 | `docker stats --no-stream` before and during B1 | CPU% / RSS per container |
| B5 | Risk-engine scoring throughput | time `make risk-score` with the DB seeded (`make seed feeds-seed assess scan-ingest`) | findings scored/sec |

### Protocol notes

- Run each harness **3 times**, discard the first (cold caches), report the
  median of the remaining two.
- B1: ramp N through 5 000 → 50 000 → 200 000. The knee where accepted/sec
  flattens is the sustained capacity; note `WORKER_BATCH` / `WORKER_MAX_ACK_PENDING`
  values used (workers/README).
- B2: the probe polls the DB at ~10 ms resolution; subtract ~10 ms for the true
  pipeline figure. Run once on an idle stack and once concurrently with B1 —
  the delta is the queueing cost under load.
- B4: capture with `docker stats --no-stream | tee reports/stats-$(date +%s).txt`.
- Keep raw outputs in `reports/` (gitignored if large); paste medians here.

## 3. Capacity model (derive after B1/B2)

From B1's sustained rate, derive the sizing claims used in
docs/PRODUCTION-DEPLOYMENT.md:

- events/sec per worker replica → workers needed for a fleet of *X* endpoints at
  *Y* events/endpoint/min
- TimescaleDB growth: rows/day × avg row size (measure with
  `SELECT pg_size_pretty(hypertable_size('telemetry_raw'))` before/after B1)
  → disk/day per 1 000 endpoints, and the retention policy that fits the disk budget.

## 4. Results

### Run of record: 2026-11-30

| Item | Value |
|---|---|
| Host CPU / cores | Apple M3, 8 cores |
| RAM | 8 GB (Docker VM: 5.1 GB, 8 vCPUs) |
| Disk | internal SSD |
| OS | macOS 27.2 |
| Docker / Compose | 29.9.3 / 5.7.1 |
| Images | **amd64 under emulation** (built on the team's Windows machine): every number below is slower than the same stack native |
| VYREX git commit | `21ffd78` plus the uncommitted changes of round 16 (`plans/phase1-progress.md`) |
| Stack profile | core stack plus n8n, Mailpit and Ollama (no model resident); enrichment **paused** during the ingest runs, so the bench host never became an asset |
| Worker settings | 1 replica (unless stated), `WORKER_BATCH=50`, `WORKER_MAX_ACK_PENDING=500` |

Every run sends through the real agent path (mTLS + bearer token, `agent-001`'s certificate)
under a labelled host id (`host-bench-<run>`), and deletes that host's telemetry from
TimescaleDB and OpenSearch afterwards. Commands: `make bench-ingest`, `make bench-e2e`,
`make loadtest`; the drivers are `tools/fake-producer/bench_ingest.py` and `e2e_latency.py`.
Raw outputs of this run: `eval/bench/perf-20261130/`.

**The benchmarks found three defects, all fixed before the final numbers:**
- **The latency probe could never work.** It sent as agent `agent-bench` with `agent-001`'s
  certificate, which ingest-edge rightly rejects, and its default database settings were
  wrong.
- **At low traffic every event waited about 1.8 s.** The worker asked the queue for 50
  messages with a 2 s timeout, and nats-py then waits until the batch FILLS or the pull
  request expires. Fixed in `services/workers/worker.py` (`fetch_batch`): the worker takes
  the first message the moment it arrives, then whatever else is already queued.
- **The API opened a new Postgres connection for every query**, and failed the B3 gate.
  Fixed with a connection pool (`services/api/app/db.py`) opened in the app's lifespan.

### B1 — ingest throughput (sustained, end to end)

"Edge" is what ingest-edge accepted per second. "Stored" counts from the first send until
the last row was in TimescaleDB, which is the pipeline's real capacity. Each N was run 3
times; the first run is discarded and the other two are shown. One worker replica.

| N | Batch | Edge accepted/s | Stored/s, end to end | Drain lag after the last send | Rejected | Lost |
|---|---|---|---|---|---|---|
| 5 000 | 200 | 6 379 · 4 824 | 975 · 599 | 4.3 s · 7.3 s | 0 | 0 |
| 50 000 | 200 | 5 935 · 6 315 | **1 522 · 1 551** | 24.4 s · 24.3 s | 0 | 0 |
| 200 000 | 200 | 5 766 (1 run) | **1 626** | 88.3 s | 0 | 0 |

Small runs are dominated by the pipeline's fixed latency, so they understate the rate. The
sustained capacity of one worker on this machine is about **1 500–1 650 events/s end to
end**, while the edge accepts about 6 000/s. The worker is the bottleneck: under load it ran
at 74% CPU while TimescaleDB used 21% and OpenSearch 40% (B4).

**Scaling the workers** (50 000 envelopes, two runs each, after the fetch fix):

| Worker replicas | Stored/s | Drain lag | vs 1 replica |
|---|---|---|---|
| 1 | 1 692 · 1 622 | 21 s | — |
| 2 | 2 661 · 2 742 | 7 s | 1.6× |
| 3 | 3 295 · 3 225 | about 1 s | **2.0×** |

With 3 replicas the pipeline keeps pace with the sender. The limit then becomes the laptop's
shared CPU: the edge rate falls to about 3 500/s because the producer, the edge and three
workers compete for 8 emulated cores. Replicas share one durable JetStream consumer, so
scaling needs no configuration.

### B2 — end-to-end latency (ms)

Probe: one envelope at a time, polled in TimescaleDB every ~10 ms (subtract ~10 ms).

| Condition | p50 | p95 | p99 | max | lost |
|---|---|---|---|---|---|
| Idle stack, **before** the fetch fix | 1 822 | 1 846 | 2 010 | 2 107 | 0 / 200 |
| Concurrent with B1 @50k, before the fix | 1 827 | 1 993 | 9 536 | 19 833 | 0 / 100 |
| **Idle stack, after the fix** | **69** | **84** | 188 | 379 | 0 / 200 |

The fix cut idle latency about 26×. Under a 50 000-event burst, probes queue behind the
backlog until the worker drains it (the p99 and max above): more replicas shorten that, as
the scaling table shows.

### B3 — API read path (k6, 20 VUs, 60 s)

| Configuration | Requests | Requests/s | p50 | p95 | `/risk/ranking` p95 | Error rate | Gate (p95<400 ms, err<1%) |
|---|---|---|---|---|---|---|---|
| Before: one connection per query | 2 922 | 47.7 | 175 ms | **691 ms** | 352 ms | 0% | **fail** |
| **After: connection pool** | 6 042 | 100.6 | **25 ms** | **80 ms** | 117 ms | 0% | **pass** |

Each virtual user reads six console endpoints, then sleeps 1 s, so about 100 requests/s is
the most 20 users can ask for: after the fix, the API is no longer what limits them.

**Database restart.** A pool must survive the database going away. Recreating the Postgres
container while probing the API once a second: without dead-peer detection, one request
hung 10 s and failed, and the API was unavailable for 18 s. With TCP keepalives and
`tcp_user_timeout` on the pooled connections (`API_DB_CONN_OPTS`), there were 0 failures in
two runs, and requests succeeded within 1–3 s.

### B4 — resource footprint

**2026-11-30, on the 8 GB laptop above** (core stack plus n8n, Mailpit, Ollama). Memory at
rest, then CPU at the peak of a 50 000-event B1 run:

| Container | At rest | CPU under B1 |
|---|---|---|
| opensearch | 1.46 GiB | 40% |
| n8n | 557 MiB | 0.2% |
| postgres | 187 MiB | 0% |
| grafana | 157 MiB | 0% |
| api | 116 MiB | 0.6% |
| timescaledb | 114 MiB | 21% |
| ollama (no model) | 96 MiB | 0% |
| mailpit | 63 MiB | 0% |
| workers | 54 MiB | **74%** (the bottleneck) |
| ingest-edge | 30 MiB | 0% at the sample instant |
| nats | 27 MiB | 5% |
| console | 22 MiB | 0% |
| **total** | **≈ 2.9 GiB** | |

Earlier measurement, 2026-08-29, full stack idle (14 containers, `--profile agentic`), 16 GB
host with **5.788 GiB allocated to Docker**. `docker stats --no-stream`.

| Container | Idle CPU% | Idle RSS | Under B1 |
|---|---|---|---|
| opensearch | 1.22% | **1.208 GiB** | see the 2026-11-30 table above |
| n8n | 0.31% | 484 MiB | |
| ollama (no model resident) | 0.00% | 111 MiB | |
| timescaledb | 0.01% | 89 MiB | |
| investigation-orchestrator | 0.00% | 77 MiB | |
| api | 0.20% | 69 MiB | |
| grafana | 0.05% | 60 MiB | |
| postgres | 0.00% | 58 MiB | |
| enrichment | 0.00% | 39 MiB | |
| workers | 0.09% | 32 MiB | |
| mailpit | 0.00% | 23 MiB | |
| ingest-edge | 3.26% | 7.9 MiB | |
| nats | 0.08% | 6.5 MiB | |
| console (nginx) | 0.00% | 6.7 MiB | |
| **total** | | **≈ 2.3 GiB** | |

Two things worth saying out loud. **OpenSearch alone is over half the idle footprint** —
more than the other thirteen services combined. And `ollama` reads as 111 MiB only because
no model is resident; loading `llama3.2:3b` adds ~2.2 GiB, which is why the heavy tools
profile and the LLM cannot coexist in 5.788 GiB. That is not a tuning problem — it is the
hardware constraint that shapes the entire agentic result below.

### B5 — risk-engine scoring

| Run | Findings / CVEs | Wall time (incl. container start) | In the scoring loop |
|---|---|---|---|
| 2026-08-29 | 63 findings | 3.7 s | — |
| 2026-11-30 `risk-engine score` (3 runs) | 1 068 findings | 10.0 · 7.7 · 7.0 s | about 4.4 s, **≈ 240 findings/s** (fusion, composite, XGBoost + SHAP, writes) |
| 2026-11-30 `exploit-predict` | 431 602 CVEs ranked, 1 009 findings updated | 105 s | includes loading the full NVD, EPSS, Exploit-DB and PoC mirror |

### B6 — investigation orchestrator, per-node latency

The measurement the architecture rests on. Taken from persisted `investigation_steps` rows
— 13 real runs, `llama3.2:3b`, CPU-only.

| Node | Runs | p50 (ms) | p95 (ms) |
|---|---|---|---|
| **synthesize** (the only LLM call) | 13 | **121 367** | 237 634 |
| intel_context | 13 | 51 | 109 |
| historical_context | 13 | 47 | 107 |
| asset_context | 12 | 46 | 320 |
| load_subject | 13 | 41 | 252 |
| fusion_context | 13 | 40 | 194 |
| attack_context | 13 | 23 | 196 |
| validate | 13 | 12 | 78 |

**Synthesis is roughly 2 600× the median specialist and 10 000× the citation validator.**
Every deterministic node finishes in tens of milliseconds; the one node that consults a
model takes two minutes. This is the strongest quantitative form of the design position:
the evidence layer is essentially free, and the whole cost — and the whole risk — sits in a
single replaceable node.

It is also why the orchestrator runs serially (`ORCH_CONCURRENCY=1`), why
`POST /investigations` needs admission control despite answering in milliseconds, and why
the console polls instead of blocking.

`asset_context` p95 (320 ms) is an outlier against its own 46 ms median: that is the run
where a missing `compliance_results` grant made it fail. Kept in the table rather than
excluded — it is a real measurement of a real failure, and the fix is pinned by a test.

### B7 — latency and stability under load, isolated pipeline (NFR-PERF-08, 2026-12-18)

`scripts/loadtest/loadtest.sh` (`make loadtest-pipeline`) starts an **isolated** copy of the
ingest path as compose project `vyrexload`: its own NATS, ingest-edge and workers. It reuses
the running TimescaleDB and OpenSearch containers, but writes only to a throwaway database
(`vyrex_load_test`) and index (`loadtest-v1`), both dropped at the end. The demo data is never
touched.

`scripts/loadtest/loadgen.py` sends at a fixed offered rate from 20 simulated agents in
batches of 50. It then reads back every stored row. Latency is measured end to end: from the
envelope's `collected_at` to `stored_at`, a column the database fills with `clock_timestamp()`
when the worker's row lands. "Lost" means accepted by the edge but never stored.

This run differs from B1 in three ways:

- the edge and workers are native arm64 builds (NATS 2.10 was still amd64 under emulation);
- traffic is plain HTTP, so this measures pipeline capacity, not TLS cost;
- there is one worker replica, and the per-agent rate limiter stays on.

Raw results: `eval/results/loadtest-20261218/` (`steps.json`, `high/steps.json`, `soak/soak.json`).

**Rate steps (30 s each).** Memory is in MB, in the order NATS / edge / workers:

| Offered/s | Achieved/s | Accepted / stored | Lost | e2e p50 (ms) | p95 | p99 | Edge HTTP p95 | Memory |
|---|---|---|---|---|---|---|---|---|
| 100 | 102 | 3,000 / 3,000 | 0 | 147 | 175 | 554 | 23 | 27 / 16 / 48 |
| 250 | 252 | 7,500 / 7,500 | 0 | 134 | 146 | 153 | 10 | 45 / 15 / 47 |
| 500 | 501 | 15,000 / 15,000 | 0 | 62 | 136 | 247 | 10 | 67 / 15 / 48 |
| 750 | 751 | 22,500 / 22,500 | 0 | 76 | 132 | 257 | 7 | 78 / 16 / 49 |
| 1,000 | 1001 | 30,000 / 30,000 | 0 | 59 | 90 | 94 | 7 | 98 / 16 / 49 |
| 1,500 | 1501 | 45,000 / 45,000 | 0 | 59 | 460 | 749 | 7 | 80 / 16 / 35 |
| 2,000 | 2001 | 60,000 / 60,000 | 0 | 52 | 131 | 370 | 7 | 111 / 14 / 35 |
| 3,000 | 3001 | 90,000 / 90,000 | 0 | 178 | 479 | 523 | 7 | 152 / 14 / 36 |
| 4,000 | 4000 | 120,000 / 120,000 | 0 | 3870 | 7720 | 8203 | 7 | 205 / 14 / 36 |
| 6,000 | 6000 | 180,000 / 180,000 | 0 | 14236 | 26645 | 27484 | 7 | 201 / 14 / 36 |

- **The knee is between 3 000 and 4 000 events/s.** Up to 3 000/s the worker keeps pace:
  p95 stays under 0.5 s and p50 under 0.2 s. At 4 000/s a backlog builds in JetStream, so
  latency grows with the run's length (p50 3.9 s). By 6 000/s the p50 is 14 s.
- **Nothing is lost or refused at any rate.** The edge still answers in under 10 ms at
  6 000/s, and the broker holds the excess until the worker drains it. Overload therefore
  shows up as delay, never as data loss. Each step ran after the previous one, so the
  6 000/s step also carries the 4 000/s backlog.
- The single-worker capacity is about twice B1's emulated 1 500–1 650/s. That is consistent
  with native images: B1's own scaling table reached 3 300/s with three emulated replicas.

**Soak: 1 hour at 1 500 events/s (about half the knee).** 58 one-minute chunks (the rest of
the hour went to read-back):

| Sent | Accepted | Stored | Lost | Rejected | Achieved rate (worst chunk) |
|---|---|---|---|---|---|
| 5 220 000 | 5 220 000 | 5 220 000 | **0** | 0 | 1 500.3/s |

End-to-end latency per minute:

- p50: median 56 ms;
- p95: median 96 ms, worst minute 348 ms;
- p99: worst minute 693 ms;
- single slowest event: 896 ms.

Memory, mean of the first 10 minutes against the last 10:

| Container | First 10 min | Last 10 min |
|---|---|---|
| NATS | 170 MB | 161 MB |
| Edge | 15.8 MB | 12.8 MB |
| Workers | 39.7 MB | 36.0 MB |

This is a first-10 vs last-10 comparison only. NATS rises from 92 MB in the first minute to
a plateau as JetStream's file-store cache fills, then stays between 140 and 210 MB; it is 173 MB
in the last minute. The run has 58 one-minute chunks, fewer than the 90 that the pre-set growth
measure in `scripts/loadtest/soak_report.py` needs (30 min warm-up, then minutes 31-60 against
the last 30), so this soak cannot be judged by that measure.

**Against NFR-PERF-08.** At laptop scale, the soak met these fit criteria:

- zero loss;
- p95 well under a second.

Memory growth is not judged by this 1 h run: it showed no rise between the first 10 and last
10 minutes, which is not the pre-set growth measure.

**Second soak: 500 events/s, 226 minutes** (19 December, planned for 6 h;
`eval/results/soak-20261219-6h/README.md`). 6,390,000 accepted and stored, **0 lost**. Memory
-11.3% by the pre-set measure (limit +10%). p95 was above 1 s in 9 of 213 minutes. The worst was
a 3-minute stall while Go tests were compiled on the same laptop: 18,346 events were stored
more than 30 s after their minute, and the tool then in use printed them as lost. It now
recounts every chunk after the run and reports late and lost separately.

Still with the lab hardware (item 22):

- the rated 1 000 events/s over 24 hours, with TLS and mTLS on;
- several worker replicas.

## 5. Reporting in the thesis

Quote B1 (sustained events/sec), B2 idle p95, and B3's gate result in the
evaluation chapter, with the run-of-record environment table as a footnote. The honest
framing:
- single-host numbers on an 8 GB laptop running emulated images are the floor;
- adding worker replicas doubled throughput on that one machine (1 → 3 replicas);
- the K3s deployment scales workers across nodes (deploy/helm), which stays a claim about
  architecture until a multi-node run is recorded;
- "events/s" here means telemetry envelopes from one agent identity. A fleet's rate depends
  on events per endpoint per minute, which is §3's capacity model.
