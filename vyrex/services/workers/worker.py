"""Telemetry worker — consume from JetStream, fan out to the data stores.

Flow:  JetStream (TELEMETRY / telemetry.v1.>)  ->  validate  ->  TimescaleDB  ->  ack
                                               ->  validate  ->  OpenSearch   ->  ack

Design notes:
- **One reader per store.** Each has its own durable consumer, so its own place in the stream.
  Detection reads TimescaleDB, and it must not wait for a search store that is down. Until
  2026-12-27 both were written by one reader that gave an event up after five tries: a search
  store that was away for a minute lost those events for search, an event store that was away for
  half a minute lost them altogether, and nothing showed it.
- **An outage is waited out.** The batch in hand is held until the store is back; the rest stays in
  the stream, which keeps 7 days.
- **Durable pull consumer.** Position is persisted server-side, so a worker
  restart resumes exactly where it left off (replay/no-loss). Scale out by
  running N replicas sharing the same durable name — JetStream load-balances.
- **Back-pressure** is a property of the broker: `max_ack_pending` bounds how
  many un-acked messages the server will hand out. If the data stores slow down,
  we stop acking, the server stops delivering, and messages safely accumulate in
  the stream instead of being dropped. `SLOW_MS` lets us demonstrate this.
- **Broker-agnostic seam:** all NATS specifics live in this file; the storage
  fan-out (storage.py) knows nothing about the broker, so Kafka could replace it.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import ssl
import signal
import time
from datetime import datetime, timezone
from pathlib import Path

import nats
import nats.errors
from jsonschema import Draft202012Validator
from nats.js.api import AckPolicy, ConsumerConfig, StorageType, StreamConfig

from storage import Storage, TransientStorageError

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("workers")


def env(k: str, default: str) -> str:
    return os.getenv(k) or default


NATS_URL = env("NATS_URL", "nats://nats:4222")
STREAM = env("INGEST_STREAM", "TELEMETRY")
SUBJECT_PREFIX = env("INGEST_SUBJECT_PREFIX", "telemetry.v1")
DURABLE = env("WORKER_DURABLE", "telemetry-workers")
SEARCH_DURABLE = f"{DURABLE}-search"      # its own place in the stream (deploy/nats/nats.conf allows it)
INBOX_PREFIX = env("NATS_INBOX_PREFIX", "_INBOX")   # per-service reply inbox (deploy/nats/nats.conf)
BATCH = int(env("WORKER_BATCH", "50"))
ACK_WAIT = int(env("WORKER_ACK_WAIT", "30"))
MAX_ACK_PENDING = int(env("WORKER_MAX_ACK_PENDING", "500"))
SLOW_MS = int(env("WORKER_SLOW_MS", "0"))  # artificial per-batch delay to demo back-pressure
# Fetching (benchmark B2 finding): wait up to FETCH_WAIT for the FIRST message, then take what
# else is already queued within FETCH_GATHER. See fetch_batch().
FETCH_WAIT = float(env("WORKER_FETCH_WAIT", "2"))
FETCH_GATHER = float(env("WORKER_FETCH_GATHER", "0.05"))
# Reliability (review fix D2): one event that fails while its neighbours are stored is dead-lettered
# after this many deliveries (about six minutes) instead of being redelivered forever.
MAX_DELIVER = int(env("WORKER_MAX_DELIVER", "20"))
RETRY_BACKOFF_S = float(env("WORKER_RETRY_BACKOFF_S", "2"))
RETRY_MAX_S = 30.0
DLQ_STREAM = env("WORKER_DLQ_STREAM", "TELEMETRY_DLQ")
DLQ_PREFIX = env("WORKER_DLQ_PREFIX", "deadletter.telemetry")


def insecure_db_password() -> bool:
    """Production must be given the telemetry store's password, never fall back to soc/soc."""
    return (env("SOC_ENV", "development").lower() == "production"
            and env("TIMESCALE_PASSWORD", "soc") == "soc")


def nats_tls() -> dict:
    """TLS options for nats.connect (the broker requires TLS: deploy/nats/nats.conf).

    The broker's certificate is verified against the platform CA in NATS_CA_FILE, chain and
    hostname, TLS 1.2 or newer. Unset means no CA to verify with: the connection fails
    against a TLS broker rather than trusting an unverified one."""
    ca = os.getenv("NATS_CA_FILE")
    if not ca:
        return {}
    ctx = ssl.create_default_context(cafile=ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return {"tls": ctx}

PG_DSN = (
    f"host={env('TIMESCALE_HOST', 'timescaledb')} port={env('TIMESCALE_PORT_INTERNAL', '5432')} "
    f"dbname={env('TIMESCALE_DB', 'soc_telemetry')} user={env('TIMESCALE_USER', 'soc')} "
    f"password={env('TIMESCALE_PASSWORD', 'soc')}"
)
# NFR-SEC-06: scheme, CA and credentials from the environment (production: https + cluster CA +
# the soc-opensearch secret). It was hard-coded to http with no auth, so the chart's https
# OpenSearch could never have been written to.
OS_URL = (f"{env('OPENSEARCH_SCHEME', 'http')}://{env('OPENSEARCH_HOST', 'opensearch')}:"
          f"{env('OPENSEARCH_PORT_INTERNAL', env('OPENSEARCH_PORT', '9200'))}")
OS_CA_FILE = env("OPENSEARCH_CA_FILE", "")
OS_AUTH = (env("OPENSEARCH_USER", ""), env("OPENSEARCH_PASSWORD", "")) if env("OPENSEARCH_USER", "") else None
OS_INDEX = env("OPENSEARCH_INDEX", "telemetry-v1")

# Defense-in-depth: re-validate against the same schema ingest-edge uses.
_SCHEMA_PATH = Path(env("SCHEMA_PATH", "/app/schema/envelope.schema.json"))
_validator: Draft202012Validator | None = None
if _SCHEMA_PATH.exists():
    _validator = Draft202012Validator(json.loads(_SCHEMA_PATH.read_text()))


async def ensure_stream(js) -> None:
    """Create the stream if it doesn't exist (workers may start before ingest-edge)."""
    try:
        await js.stream_info(STREAM)
    except Exception:
        await js.add_stream(
            StreamConfig(
                name=STREAM,
                subjects=[f"{SUBJECT_PREFIX}.>"],
                storage=StorageType.FILE,
                max_age=7 * 24 * 3600,
            )
        )
        log.info("created stream %s", STREAM)
    # Dead-letter stream: messages that can never be stored land here WITH the reason,
    # instead of being dropped silently or blocking the consumer forever (review fix D2).
    try:
        await js.stream_info(DLQ_STREAM)
    except Exception:
        await js.add_stream(StreamConfig(name=DLQ_STREAM, subjects=[f"{DLQ_PREFIX}.>"],
                                         storage=StorageType.FILE, max_age=30 * 24 * 3600))
        log.info("created dead-letter stream %s", DLQ_STREAM)


def _deliveries(m) -> int:
    return m.metadata.num_delivered if m.metadata else 1


async def dead_letter(js, m, reason: str) -> None:
    """Park a message we will never be able to store, with why, then stop its redelivery."""
    meta = m.metadata
    headers = {
        "Vyrex-DLQ-Reason": reason[:1000],
        "Vyrex-Original-Subject": m.subject,
        "Vyrex-Stream-Seq": str(meta.sequence.stream if meta else ""),
        "Vyrex-Deliveries": str(_deliveries(m)),
    }
    try:
        await js.publish(f"{DLQ_PREFIX}.{m.subject.rsplit('.', 1)[-1]}", m.data, headers=headers)
    except Exception as e:  # never lose it silently: leave it unacked for redelivery instead
        log.error("dead-letter publish failed (%s); leaving message for redelivery", e)
        return
    log.warning("dead-lettered stream_seq=%s after %d deliveries: %s",
                headers["Vyrex-Stream-Seq"], _deliveries(m), reason)
    await m.term()


async def retry_or_dead_letter(js, m, reason: str) -> None:
    """Transient trouble: retry with growing backoff, but never forever."""
    n = _deliveries(m)
    if n >= MAX_DELIVER:
        await dead_letter(js, m, f"still failing after {n} deliveries: {reason}")
    else:
        await m.nak(delay=min(RETRY_BACKOFF_S * n, RETRY_MAX_S))


async def fetch_batch(psub, batch: int, wait: float = FETCH_WAIT, gather: float = FETCH_GATHER) -> list:
    """Up to `batch` messages: the first as soon as it arrives, then whatever else is queued.

    The worker used to call `fetch(batch, timeout=2)`. When the stream is empty, nats-py then
    long-polls until the batch FILLS or the pull request expires, so at low traffic every
    event waited for the 2-second expiry before being stored: the end-to-end latency
    benchmark (docs/BENCHMARKS.md, B2) measured p50 1.8 s on an idle stack. Now the first
    message is returned the moment it arrives (fetch of 1), and the rest of the batch is
    whatever is already pending (nats-py asks the server with no_wait first), waiting at most
    `gather` seconds. Under load the second fetch still returns a full batch immediately.
    Raises the timeout error when nothing arrives within `wait`, like fetch() does."""
    msgs = await psub.fetch(1, timeout=wait)
    if batch > 1:
        try:
            msgs += await psub.fetch(batch - 1, timeout=gather)
        except (asyncio.TimeoutError, nats.errors.TimeoutError):
            pass
    return msgs


async def pause(stop: asyncio.Event, seconds: float) -> None:
    try:
        await asyncio.wait_for(stop.wait(), seconds)
    except asyncio.TimeoutError:
        pass


async def subscribe(js, durable: str):
    return await js.pull_subscribe(
        subject=f"{SUBJECT_PREFIX}.>",
        durable=durable,
        stream=STREAM,
        # nats-py's pull consumer does NOT inherit the connection's inbox prefix (it defaults
        # to "_INBOX."), and the broker only lets this user subscribe to its own inboxes.
        inbox_prefix=f"{INBOX_PREFIX}.".encode(),
        config=ConsumerConfig(durable_name=durable, ack_policy=AckPolicy.EXPLICIT,
                              ack_wait=ACK_WAIT, max_ack_pending=MAX_ACK_PENDING),
    )


async def parse(js, msgs: list, park: bool) -> tuple[list, list]:
    """The valid events of a batch and their messages. A malformed one is never storable: it is
    dead-lettered with the reason by one reader, and skipped by the other."""
    docs, good = [], []
    for m in msgs:
        try:
            doc = json.loads(m.data)
            if _validator is not None:
                _validator.validate(doc)
        except Exception as e:  # noqa: BLE001
            await (dead_letter(js, m, f"invalid envelope: {e}") if park else m.term())
            continue
        # Robustness: direct broker publishers (e.g. sensor-bridge) may omit ingested_at, which
        # ingest-edge would normally stamp. Taken from the BROKER timestamp, not now(): a
        # redelivery must carry the same one, or the (event_id, ingested_at) key cannot see it.
        ts = m.metadata.timestamp if m.metadata and m.metadata.timestamp else datetime.now(timezone.utc)
        doc.setdefault("ingested_at", ts.isoformat())
        docs.append(doc)
        good.append(m)
    return docs, good


async def hold(name: str, msgs: list, write, reopen, stop: asyncio.Event):
    """Write the batch, waiting as long as the store is away. None when the worker is told to stop.

    The messages stay in hand: each is told to the broker as "in progress", so waiting does not
    count as a failed delivery, and events are not given up for an outage."""
    waited, began, said = 1.0, time.monotonic(), float("-inf")   # said: not yet
    while True:
        try:
            if waited > 1:
                await reopen()                 # it may have come back empty
            out = await write()
            if waited > 1:
                log.warning("%s is back after %.0f s: writing what has waited", name, time.monotonic() - began)
            return out
        except TransientStorageError as e:
            if time.monotonic() - said > 60:
                log.error("%s, events wait in the queue: %s", name, str(e).splitlines()[0] if str(e) else e)
                said = time.monotonic()
        for m in msgs:
            await m.in_progress()
        await pause(stop, waited)
        if stop.is_set():
            return None                        # the broker hands them out again
        waited = min(waited * 2, 10.0, ACK_WAIT / 3)


async def reader(js, name: str, durable: str, write, reopen, stop: asyncio.Event, park: bool) -> None:
    """Empty one durable consumer into one store until told to stop."""
    psub = await subscribe(js, durable)
    log.info("%s: reading stream=%s durable=%s batch=%d max_ack_pending=%d slow_ms=%d",
             name, STREAM, durable, BATCH, MAX_ACK_PENDING, SLOW_MS)
    await hold(name, [], reopen, reopen, stop)
    total = 0
    while not stop.is_set():
        try:
            msgs = await fetch_batch(psub, BATCH)
        except (asyncio.TimeoutError, nats.errors.TimeoutError):
            continue
        docs, good = await parse(js, msgs, park)
        if not good:
            continue
        seqs = [m.metadata.sequence.stream if m.metadata else None for m in good]
        out = await hold(name, good, lambda: write(docs, seqs), reopen, stop)
        if out is None:
            return
        bad, retry = out
        for i, m in enumerate(good):
            if i in bad:
                await dead_letter(js, m, bad[i])
            elif i in retry:
                await retry_or_dead_letter(js, m, f"{name} asked to try this event again")
            else:
                await m.ack()
        stored = len(good) - len(bad) - len(retry)
        total += stored
        log.info("%s: processed batch=%d stored=%d dead_lettered=%d retrying=%d total=%d",
                 name, len(good), stored, len(bad), len(retry), total)
        if SLOW_MS:
            await pause(stop, SLOW_MS / 1000.0)
    log.info("%s: draining; processed total=%d", name, total)


async def keep_going(name: str, start, stop: asyncio.Event) -> None:
    """One reader that fails must not take the other with it."""
    while not stop.is_set():
        try:
            await start()
        except Exception as e:  # noqa: BLE001
            log.error("%s: the reader failed (%s: %s), starting it again in 5 s", name, type(e).__name__, e)
            await pause(stop, 5)


async def run() -> None:
    if env("SOC_ENV", "development").lower() == "production" and not os.getenv("NATS_CA_FILE"):
        # The workers read EVERY source's telemetry: never over a plaintext broker link.
        raise SystemExit("refusing to start in production: NATS_CA_FILE is empty, so the "
                         "broker connection would not be TLS")
    if insecure_db_password():
        raise SystemExit("refusing to start in production: TIMESCALE_PASSWORD is missing or the "
                         "development default")
    storage = Storage(PG_DSN, OS_URL, OS_INDEX, ca_file=OS_CA_FILE, auth=OS_AUTH)

    nc = await nats.connect(NATS_URL, name="telemetry-worker", reconnect_time_wait=1, max_reconnect_attempts=-1,
                             inbox_prefix=INBOX_PREFIX.encode(),  # own inbox: deploy/nats/nats.conf
                             **nats_tls())
    js = nc.jetstream()
    await ensure_stream(js)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)

    async def to_timescale(docs, seqs):
        return await storage.write_timescale([Storage.to_row(d, s) for d, s in zip(docs, seqs)])

    async def to_opensearch(docs, seqs):
        bad, retry = await storage.write_opensearch(docs)
        return {i: why + " (the event store has it)" for i, why in bad.items()}, retry

    await asyncio.gather(
        keep_going("event store", lambda: reader(js, "event store", DURABLE, to_timescale, storage.open_timescale, stop, park=True), stop),
        keep_going("search store", lambda: reader(js, "search store", SEARCH_DURABLE, to_opensearch, storage.open_opensearch, stop, park=False), stop))
    await nc.drain()
    await storage.close()


if __name__ == "__main__":
    asyncio.run(run())
