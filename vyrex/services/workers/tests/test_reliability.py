"""Telemetry worker reliability (review fix D2) — the workers' first tests.

Reproduced live before the fix: one event delivered twice became 2 TimescaleDB rows
(OpenSearch kept 1), and a batch holding one document OpenSearch rejects (host.ip
"not-an-ip") was redelivered forever — 12 cycles turned 4 events into 48 rows, and the 3
good events were never acknowledged.

Storage tests use a THROWAWAY TimescaleDB database (TS_TEST_DSN) and skip without one;
OpenSearch is replayed through httpx.MockTransport so each kind of per-item rejection can
be exercised exactly. The retry/dead-letter policy is tested with fake messages.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
import psycopg
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import storage as S  # noqa: E402
import worker as W   # noqa: E402

DSN = os.environ.get("TS_TEST_DSN", "")


def _ts_available() -> bool:
    if not DSN:
        return False
    try:
        with psycopg.connect(f"{DSN} connect_timeout=2"):
            return True
    except Exception:
        return False


needs_ts = pytest.mark.skipif(not _ts_available(), reason="no throwaway TimescaleDB (TS_TEST_DSN)")


def _env(ip="10.0.0.5", eid=None):
    now = datetime.now(timezone.utc).isoformat()
    return {"schema_version": "1.0", "event_id": eid or str(uuid.uuid4()), "agent_id": "t",
            "host": {"host_id": "h", "hostname": "h", "ip": ip}, "collected_at": now,
            "ingested_at": now, "kind": "system_info", "payload": {"metric": "cpu", "value": 1}}


def _store(transport=None) -> S.Storage:
    st = S.Storage(DSN, "http://opensearch.test:9200", "telemetry-test")
    st._http = httpx.AsyncClient(transport=transport or httpx.MockTransport(lambda r: httpx.Response(200, json={"errors": False, "items": []})))
    return st


def _count(eid) -> int:
    with psycopg.connect(DSN) as c:
        return c.execute("SELECT count(*) FROM telemetry_raw WHERE event_id=%s", (eid,)).fetchone()[0]


@pytest.fixture(scope="module", autouse=True)
def _schema():
    if _ts_available():
        async def go():
            st = _store()
            conn = await st._pg()
            async with conn.cursor() as cur:
                await cur.execute(S._DDL)
            await st.close()
        asyncio.run(go())


# ------------------------------------------------------------ TimescaleDB ---
@needs_ts
def test_redelivered_rows_are_stored_once():
    e = _env()
    row = S.Storage.to_row(e, 1)

    async def go():
        st = _store()
        assert await st.write_timescale([row]) == {}
        assert await st.write_timescale([row]) == {}      # the redelivery
        await st.close()
    asyncio.run(go())
    assert _count(e["event_id"]) == 1


@needs_ts
def test_one_bad_row_is_isolated_and_the_good_rows_are_stored():
    good1, good2 = _env(), _env()
    bad = _env()
    bad_row = list(S.Storage.to_row(bad, 2))
    bad_row[1] = "not-a-timestamp"                       # collected_at: rejected by Postgres

    async def go():
        st = _store()
        out = await st.write_timescale([S.Storage.to_row(good1, 1), tuple(bad_row), S.Storage.to_row(good2, 3)])
        await st.close()
        return out
    bad_idx = asyncio.run(go())
    assert list(bad_idx) == [1] and "timescaledb rejected" in bad_idx[1]
    assert _count(good1["event_id"]) == 1 and _count(good2["event_id"]) == 1


@needs_ts
def test_a_dropped_connection_is_reopened():
    async def go():
        st = _store()
        await st.write_timescale([S.Storage.to_row(_env(), 1)])
        await st._conn.close()                          # e.g. TimescaleDB restarted
        e = _env()
        assert await st.write_timescale([S.Storage.to_row(e, 2)]) == {}
        await st.close()
        return e
    e = asyncio.run(go())
    assert _count(e["event_id"]) == 1


# ------------------------------------------------------------- OpenSearch ---
def _bulk(items):
    return httpx.MockTransport(lambda r: httpx.Response(200, json={"errors": True, "items": items}))


def test_opensearch_rejection_is_per_document_not_per_batch():
    items = [{"index": {"status": 201}},
             {"index": {"status": 400, "error": {"type": "mapper_parsing_exception",
                                                 "reason": "failed to parse field [host.ip]"}}},
             {"index": {"status": 201}},
             {"index": {"status": 429, "error": {"type": "es_rejected_execution_exception", "reason": "busy"}}}]

    async def go():
        st = S.Storage("", "http://os.test:9200", "x")
        st._http = httpx.AsyncClient(transport=_bulk(items))
        return await st.write_opensearch([_env(), _env("not-an-ip"), _env(), _env()])
    bad, retry = asyncio.run(go())
    assert list(bad) == [1] and "mapper_parsing_exception" in bad[1]
    assert retry == {3}


@pytest.mark.parametrize("status", [429, 503])
def test_an_overloaded_or_down_opensearch_is_transient(status):
    async def go():
        st = S.Storage("", "http://os.test:9200", "x")
        st._http = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(status)))
        await st.write_opensearch([_env()])
    with pytest.raises(S.TransientStorageError):
        asyncio.run(go())


def test_an_unreachable_opensearch_is_transient():
    def boom(r):
        raise httpx.ConnectError("refused")

    async def go():
        st = S.Storage("", "http://os.test:9200", "x")
        st._http = httpx.AsyncClient(transport=httpx.MockTransport(boom))
        await st.write_opensearch([_env()])
    with pytest.raises(S.TransientStorageError):
        asyncio.run(go())


# ------------------------------------------------------ retry / dead-letter ---
class _Meta:
    def __init__(self, n):
        self.num_delivered = n

        class _Seq: stream = 42
        self.sequence = _Seq()


class _Msg:
    def __init__(self, n=1):
        self.metadata, self.subject, self.data = _Meta(n), "telemetry.v1.system_info", b"{}"
        self.calls = []

    async def nak(self, delay=None):
        self.calls.append(("nak", delay))

    async def term(self):
        self.calls.append(("term", None))


class _JS:
    def __init__(self, fail=False):
        self.published, self.fail = [], fail

    async def publish(self, subject, data, headers=None):
        if self.fail:
            raise RuntimeError("broker down")
        self.published.append((subject, headers))


def test_transient_failures_back_off_and_are_retried():
    m, js = _Msg(n=2), _JS()
    asyncio.run(W.retry_or_dead_letter(js, m, "timescaledb unavailable"))
    assert m.calls == [("nak", W.RETRY_BACKOFF_S * 2)] and js.published == []


def test_a_message_is_dead_lettered_after_max_deliveries_not_retried_forever():
    m, js = _Msg(n=W.MAX_DELIVER), _JS()
    asyncio.run(W.retry_or_dead_letter(js, m, "opensearch down"))
    assert m.calls == [("term", None)]
    subject, headers = js.published[0]
    assert subject == f"{W.DLQ_PREFIX}.system_info"
    assert "opensearch down" in headers["Vyrex-DLQ-Reason"] and headers["Vyrex-Deliveries"] == str(W.MAX_DELIVER)


def test_if_the_dead_letter_publish_fails_the_message_is_kept_not_lost():
    m = _Msg(n=W.MAX_DELIVER)
    asyncio.run(W.dead_letter(_JS(fail=True), m, "bad"))
    assert m.calls == [], "terminated without being parked anywhere: that would be silent loss"


# ------------------------------------------- fetching (benchmark B2 finding) ----
class _FakePull:
    """Mimics nats-py PullSubscription.fetch: returns what is queued at once; with nothing
    queued it waits for its timeout and raises (as a long poll that expires)."""

    def __init__(self, queued: int, arrive_after: float | None = None):
        self.queued = queued
        self.arrive_after = arrive_after          # one message lands after this delay
        self.calls = []

    async def fetch(self, n, timeout):
        import nats
        self.calls.append((n, timeout))
        if self.queued:
            k = min(n, self.queued)
            self.queued -= k
            return [object() for _ in range(k)]
        if self.arrive_after is not None and self.arrive_after <= timeout:
            await asyncio.sleep(self.arrive_after)
            self.arrive_after = None
            return [object()]
        await asyncio.sleep(timeout)
        raise nats.errors.TimeoutError


def test_a_lone_event_is_returned_when_it_arrives_not_when_the_poll_expires():
    import time
    pull = _FakePull(queued=0, arrive_after=0.05)
    t0 = time.perf_counter()
    msgs = asyncio.run(W.fetch_batch(pull, 50, wait=2.0, gather=0.05))
    took = time.perf_counter() - t0
    assert len(msgs) == 1
    assert took < 0.5, f"took {took:.2f}s: the event waited for the batch to fill"


def test_under_load_a_full_batch_is_still_taken():
    pull = _FakePull(queued=120)
    msgs = asyncio.run(W.fetch_batch(pull, 50, wait=2.0, gather=0.05))
    assert len(msgs) == 50 and pull.queued == 70
    assert pull.calls == [(1, 2.0), (49, 0.05)]


def test_nothing_arriving_still_times_out_like_fetch():
    import nats
    pull = _FakePull(queued=0)
    with pytest.raises(nats.errors.TimeoutError):
        asyncio.run(W.fetch_batch(pull, 50, wait=0.1, gather=0.05))
