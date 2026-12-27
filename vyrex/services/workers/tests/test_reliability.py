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
        assert await st.write_timescale([row]) == ({}, set())
        assert await st.write_timescale([row]) == ({}, set())      # the redelivery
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
    bad_idx, retry = asyncio.run(go())
    assert not retry
    assert list(bad_idx) == [1] and "timescaledb rejected" in bad_idx[1]
    assert _count(good1["event_id"]) == 1 and _count(good2["event_id"]) == 1


@needs_ts
def test_a_dropped_connection_is_reopened():
    async def go():
        st = _store()
        await st.write_timescale([S.Storage.to_row(_env(), 1)])
        await st._conn.close()                          # e.g. TimescaleDB restarted
        e = _env()
        assert await st.write_timescale([S.Storage.to_row(e, 2)]) == ({}, set())
        await st.close()
        return e
    e = asyncio.run(go())
    assert _count(e["event_id"]) == 1


# ------------------------------------------------------------- OpenSearch ---
def _batch(refuses_always: bool):
    """Four documents: the second has an address that is none, for the fourth the index is busy."""
    ok = {"index": {"status": 201}}
    no = {"index": {"status": 400, "error": {"type": "mapper_parsing_exception", "reason": "failed to parse field [host.ip]"}}}
    busy = {"index": {"status": 429, "error": {"type": "es_rejected_execution_exception", "reason": "busy"}}}
    sent = []

    def answer(req):
        docs = [json.loads(x) for x in req.content.decode().splitlines()][1::2]
        sent.append(docs)
        items = [ok, no, ok, busy] if len(docs) == 4 else [no if refuses_always else ok]
        return httpx.Response(200, json={"errors": any("error" in i["index"] for i in items), "items": items})

    async def go():
        st = S.Storage("", "http://os.test:9200", "x")
        st._http = httpx.AsyncClient(transport=httpx.MockTransport(answer))
        return await st.write_opensearch([_env(), _env("not-an-ip"), _env(), _env()])
    return *asyncio.run(go()), sent


def test_opensearch_rejection_is_per_document_not_per_batch():
    bad, retry, _ = _batch(refuses_always=True)
    assert list(bad) == [1] and "mapper_parsing_exception" in bad[1]
    assert retry == {3}


def test_a_refused_field_is_set_aside_and_the_document_kept():
    bad, retry, sent = _batch(refuses_always=False)
    assert not bad and retry == {3}
    assert len(sent) == 2 and sent[1][0]["host"]["ip_raw"] == "not-an-ip" and "ip" not in sent[1][0]["host"]


@pytest.mark.parametrize("status", [429, 503])
def test_an_overloaded_or_down_opensearch_is_transient(status):
    async def go():
        st = S.Storage("", "http://os.test:9200", "x")
        st._http = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(status)))
        await st.write_opensearch([_env()])
    with pytest.raises(S.TransientStorageError):
        asyncio.run(go())


@pytest.mark.parametrize("kind", ["cluster_block_exception", "index_not_found_exception"])
def test_an_index_that_takes_nothing_is_an_outage_not_bad_documents(kind):
    """A disk that is nearly full makes the index read-only: HTTP 200, and every item refused."""
    item = {"index": {"status": 403, "error": {"type": kind, "reason": "index is read-only"}}}

    async def go():
        st = S.Storage("", "http://os.test:9200", "x")
        st._http = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"errors": True, "items": [item]})))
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


@pytest.mark.parametrize("error,fault", [
    (psycopg.errors.ProgramLimitExceeded, "row"),            # an OperationalError, and still the row's own
    (psycopg.errors.UntranslatableCharacter, "row"), (psycopg.errors.NotNullViolation, "row"),
    (psycopg.errors.AdminShutdown, "store"), (psycopg.errors.DiskFull, "store"), (psycopg.errors.UndefinedTable, "store"),
    (psycopg.errors.ReadOnlySqlTransaction, "store"), (psycopg.OperationalError, "store"), (psycopg.errors.InternalError_, "unclear"),
])
def test_whose_fault_a_database_error_is(error, fault):
    assert S._whose_fault(error("x")) == fault


# ----------------------------------------------------- an outage is waited out ---
class _Held:
    def __init__(self, doc=None):
        self.data = json.dumps(doc if doc is not None else _env()).encode()
        self.subject, self.metadata, self.calls = "telemetry.v1.system_info", _Meta(1), []
        self.metadata.timestamp = datetime(2026, 12, 27, tzinfo=timezone.utc)

    def __getattr__(self, name):
        async def call(*a, **k):
            self.calls.append(name)
        return call


def _hold(fails: int, monkeypatch, stop_after: int | None = None):
    tries, opened, m, stop = [], [], _Held(), asyncio.Event()

    async def write():
        tries.append(1)
        if len(tries) <= fails:
            raise S.TransientStorageError("away")
        return {}, set()

    async def reopen():
        opened.append(1)

    async def quick(ev, seconds):
        assert seconds <= W.ACK_WAIT / 3, "longer than the broker waits for a sign: it would hand the event out twice"
        if stop_after and len(tries) >= stop_after:
            ev.set()
    monkeypatch.setattr(W, "pause", quick)
    return asyncio.run(W.hold("event store", [m], write, reopen, stop)), m, tries, opened


def test_an_outage_of_any_length_gives_up_no_event(monkeypatch):
    out, m, tries, opened = _hold(500, monkeypatch)
    assert out == ({}, set()) and len(tries) == 501
    assert set(m.calls) == {"in_progress"}, "neither handed back nor given up while the store was away"
    assert opened, "the store may have come back empty: its tables are looked at again"


def test_told_to_stop_during_an_outage_it_leaves_the_events_with_the_broker(monkeypatch):
    out, m, _, _ = _hold(500, monkeypatch, stop_after=3)
    assert out is None and "ack" not in m.calls and "term" not in m.calls


def test_a_malformed_event_is_parked_once_although_two_readers_see_it(monkeypatch):
    from jsonschema import Draft202012Validator
    schema = Path(__file__).resolve().parents[3] / "schema/telemetry/v1/envelope.schema.json"
    if not schema.exists():
        pytest.skip("the event format is not beside the service here")
    monkeypatch.setattr(W, "_validator", Draft202012Validator(json.loads(schema.read_text())))
    js, bad, good = _JS(), _Held({**_env("10.0.0.1"), "raw_ref": None}), _Held({k: v for k, v in _env().items() if k != "ingested_at"})
    docs, kept = asyncio.run(W.parse(js, [bad, good], park=True))
    assert kept == [good] and docs[0]["ingested_at"].startswith("2026-12-27") and len(js.published) == 1
    asyncio.run(W.parse(js, [bad], park=False))
    assert len(js.published) == 1 and bad.calls == ["term", "term"]


def test_one_reader_that_fails_does_not_stop_the_other(monkeypatch):
    stop, ran = asyncio.Event(), []

    async def quick(ev, seconds):
        await asyncio.sleep(0)
    monkeypatch.setattr(W, "pause", quick)

    async def broken():
        ran.append("broken")
        raise RuntimeError("no permission for this consumer")

    async def fine():
        while ran.count("broken") < 3:
            await asyncio.sleep(0)
        ran.append("fine")
        stop.set()

    async def go():
        await asyncio.wait_for(asyncio.gather(W.keep_going("a", broken, stop), W.keep_going("b", fine, stop)), 5)
    asyncio.run(go())
    assert "fine" in ran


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
