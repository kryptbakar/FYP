# workers

**Built in:** Phase 1 (raw fan-out) · Phase 3 adds enrichment · **Language:** Python (asyncio)

Takes raw telemetry from JetStream and puts it in the two data stores. Each store has its own
reader with its own place in the stream:

```
JetStream (TELEMETRY / telemetry.v1.>)  ->  validate  ->  TimescaleDB  ->  ack     (telemetry-workers)
                                        ->  validate  ->  OpenSearch   ->  ack     (telemetry-workers-search)
```

- **TimescaleDB**: the `telemetry_raw` hypertable. Detection, trends and the pages read this.
- **OpenSearch**: the `telemetry-v1` index, `_id = event_id`, for search and hunting.

## Why it's built this way

- **A store that is away is waited for.** The batch in hand is held, the rest stays in the stream,
  which keeps 7 days. Measured on 27 December 2026 with a live agent: a minute without TimescaleDB
  and two minutes without OpenSearch, no event missing from either afterwards. Before that day one
  reader wrote both stores and gave an event up after five tries, so an outage of half a minute lost
  events for good.
- **Detection does not depend on the search store.** With OpenSearch down, TimescaleDB is still filled
  within a second, and the worker starts without it.
- **Durable pull consumers** (`WORKER_DURABLE`, and the same name with `-search`): the position is
  kept by the broker, so a restart goes on where it stopped. Run N replicas with the same name to
  scale out; JetStream shares the events among them.
- **Back-pressure** is the broker's: `WORKER_MAX_ACK_PENDING` limits what is handed out before it is
  acknowledged. `WORKER_SLOW_MS` adds a delay per batch to show this.
- **An event that can never be stored** (it does not fit the event format, or a store refuses it) goes
  to the stream `TELEMETRY_DLQ` with the reason. The console says so the same day ("By itself",
  Events were refused). `WORKER_MAX_DELIVER` (20) limits the tries for an event that fails while its
  neighbours are stored.
- **Broker-agnostic seam:** all NATS code is in `worker.py`; `storage.py` knows
  nothing about the broker, so Kafka could replace it.

After an update from an older version the broker must be restarted once, so that it allows the second
reader. `docker compose up -d` does that by itself (`NATS_CONF_VERSION`).

## Files
- `worker.py`: the two readers, waiting for a store, back-pressure, signals.
- `storage.py`: TimescaleDB tables and inserts, OpenSearch index and `_bulk`.

## Config (env)
`NATS_URL`, `INGEST_STREAM`, `INGEST_SUBJECT_PREFIX`, `WORKER_DURABLE`,
`WORKER_BATCH`, `WORKER_ACK_WAIT`, `WORKER_MAX_ACK_PENDING`, `WORKER_MAX_DELIVER`, `WORKER_SLOW_MS`,
`WORKER_FETCH_WAIT` (default 2 s: how long to wait for the first message),
`WORKER_FETCH_GATHER` (default 0.05 s: how long to collect the rest of a batch),
`TIMESCALE_*`, `OPENSEARCH_HOST`, `OPENSEARCH_INDEX`.

The two fetch settings exist because waiting for a full batch made every event wait up to
2 s at low traffic (benchmark B2: idle p50 1.8 s; 69 ms after the change). Throughput scales
with replicas, which share one durable consumer: 1 → 3 replicas doubled the stored rate on
an 8 GB laptop (docs/BENCHMARKS.md).
