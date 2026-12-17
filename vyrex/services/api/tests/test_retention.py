"""NFR-SEC-04: telemetry older than the retention window is purged from TimescaleDB and
OpenSearch, newer telemetry and everything that is not telemetry is kept, and every run is a
record in the audit chain. Runs against throwaway stores only: vyrex_ts_test (TS_TEST_DSN) and
an OpenSearch index created and deleted by the test."""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import psycopg
import pytest

from app import audit, retention, schema
from app.config import settings

TS = os.getenv("TS_TEST_DSN", "")
NOW = datetime(2026, 12, 18, 12, tzinfo=timezone.utc)
AGES = [200, 120, 95, 89, 10, 1]          # days; 90-day window -> the first three go
IDX = f"retention-test-{uuid.uuid4().hex[:8]}"


def _up(fn) -> bool:
    try:
        fn()
        return True
    except Exception:
        return False


ts_ok = bool(TS) and _up(lambda: psycopg.connect(TS, connect_timeout=2).close())
os_ok = _up(lambda: httpx.get(settings.opensearch_url, timeout=2, verify=settings.opensearch_verify,
                              auth=settings.opensearch_auth).raise_for_status())
pg_ok = _up(lambda: psycopg.connect(settings.postgres_dsn, connect_timeout=2).close())


def _seed_ts():
    with psycopg.connect(TS, autocommit=True) as c:
        c.execute("CREATE EXTENSION IF NOT EXISTS timescaledb")
        c.execute("""CREATE TABLE IF NOT EXISTS telemetry_raw (
            ingested_at timestamptz NOT NULL, collected_at timestamptz NOT NULL,
            event_id uuid NOT NULL, agent_id text NOT NULL, host_id text NOT NULL,
            hostname text, kind text NOT NULL, stream_seq bigint, payload jsonb NOT NULL)""")
        c.execute("SELECT create_hypertable('telemetry_raw', 'ingested_at', if_not_exists => TRUE)")
        c.execute("TRUNCATE telemetry_raw")
        for d in AGES:
            t = NOW - timedelta(days=d)
            c.execute("INSERT INTO telemetry_raw VALUES (%s,%s,%s,'a','h','h','process',NULL,'{}')",
                      (t, t, uuid.uuid4()))


def _ts_ages() -> list[int]:
    with psycopg.connect(TS) as c:
        return sorted(round((NOW - r[0]).total_seconds() / 86400)
                      for r in c.execute("SELECT ingested_at FROM telemetry_raw"))


@pytest.fixture
def os_index():
    c = httpx.Client(verify=settings.opensearch_verify, auth=settings.opensearch_auth, timeout=10)
    u = settings.opensearch_url
    c.put(f"{u}/{IDX}", json={"mappings": {"properties": {"ingested_at": {"type": "date"}}}})
    for d in AGES:
        c.post(f"{u}/{IDX}/_doc", json={"ingested_at": (NOW - timedelta(days=d)).isoformat()})
    c.post(f"{u}/{IDX}/_refresh")
    yield c
    c.delete(f"{u}/{IDX}")
    c.close()


def test_cutoff_refuses_a_window_below_one_day():
    assert retention.cutoff_for(90, NOW) == NOW - timedelta(days=90)
    with pytest.raises(ValueError):
        retention.cutoff_for(0, NOW)


@pytest.mark.skipif(not (ts_ok and os_ok and pg_ok), reason="needs vyrex_ts_test, OpenSearch, Postgres")
def test_purge_removes_only_old_telemetry_and_is_audited(os_index):
    schema.ensure_schema()
    _seed_ts()
    u = settings.opensearch_url

    dry = retention.run(90, dry_run=True, ts_dsn=TS, index=IDX, now=NOW)
    assert dry["timescale"]["rows"] == 3 and dry["opensearch"]["docs"] == 3
    assert _ts_ages() == sorted(AGES)                        # a dry run deletes nothing

    s = retention.run(90, ts_dsn=TS, index=IDX, now=NOW)
    assert "errors" not in s
    assert s["timescale"]["rows"] == 3 and s["timescale"]["left"] == 0
    assert s["timescale"]["chunks"]                          # whole old chunks were dropped
    assert _ts_ages() == [1, 10, 89]
    assert s["opensearch"]["docs"] == 3
    assert os_index.post(f"{u}/{IDX}/_count").json()["count"] == 3

    # both runs are on the audit chain, and the chain still verifies
    with psycopg.connect(settings.postgres_dsn) as c:
        recs = [r[0] for r in c.execute(
            "SELECT record FROM action_audit WHERE event=%s ORDER BY seq DESC LIMIT 2",
            (retention.EVENT,))]
    assert recs[0]["detail"]["dry_run"] is False and recs[1]["detail"]["dry_run"] is True
    assert recs[0]["detail"]["timescale"]["rows"] == 3 and recs[0]["actor"] == retention.ACTOR
    assert audit.verify()["ok"]


@pytest.mark.skipif(not pg_ok, reason="needs Postgres")
def test_a_failed_purge_is_audited_as_failed():
    schema.ensure_schema()
    s = retention.run(90, ts_dsn="host=127.0.0.1 port=1 dbname=x connect_timeout=1",
                      os_url="http://127.0.0.1:1", index="none", now=NOW)
    assert len(s["errors"]) == 2
    with psycopg.connect(settings.postgres_dsn) as c:
        ev = c.execute("SELECT event FROM action_audit ORDER BY seq DESC LIMIT 1").fetchone()[0]
    assert ev == retention.EVENT + "_failed"
