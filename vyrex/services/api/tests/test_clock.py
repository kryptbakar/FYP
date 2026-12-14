"""NFR-SEC-05: an agent whose clock is more than 60 s from the server's is flagged.

The agent sends its clock in X-Agent-Time on every poll (agent/responder.go); the server
records the skew per agent (app/clock.py) and lists it at GET /fleet/clock.
"""
from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from app import agent_auth, clock, db, schema
from app.config import settings
from app.routers import response as R

run = asyncio.run
NOW = datetime(2026, 12, 14, 10, 0, 0, tzinfo=timezone.utc)


def _db_available() -> bool:
    async def probe() -> bool:
        async with await psycopg.AsyncConnection.connect(f"{settings.postgres_dsn} connect_timeout=2") as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT 1")
        return True
    try:
        return run(probe())
    except Exception:
        return False


needs_db = pytest.mark.skipif(not _db_available(), reason="no Postgres available")


@pytest.fixture(scope="module", autouse=True)
def _schema():
    if _db_available():
        schema.ensure_schema()


def test_agent_time_parsing():
    # Go's RFC3339Nano writes up to 9 fractional digits; Python 3.11+ fromisoformat accepts them.
    assert clock.parse_agent_time("2026-12-14T10:00:00.123456789Z") is not None
    assert clock.parse_agent_time("2026-12-14T10:00:00Z") == NOW
    assert clock.parse_agent_time("2026-12-14T10:00:00.5+00:00") == NOW + timedelta(milliseconds=500)
    assert clock.parse_agent_time("yesterday") is None and clock.parse_agent_time(None) is None


def _agent() -> str:
    return f"agent-clk-{uuid.uuid4().hex[:6]}"


@needs_db
def test_a_clock_90_s_fast_is_flagged_and_listed():
    a = _agent()
    skew = run(clock.record(a, (NOW + timedelta(seconds=90)).isoformat(), now=NOW))
    assert skew == 90
    out = run(clock.fleet())
    assert a in out["flagged"] and out["limit_s"] == 60


@needs_db
def test_a_clock_within_tolerance_is_not_flagged_and_a_fix_clears_the_flag():
    a = _agent()
    run(clock.record(a, (NOW - timedelta(seconds=75)).isoformat(), now=NOW))
    assert a in run(clock.fleet())["flagged"]
    run(clock.record(a, (NOW + timedelta(seconds=2)).isoformat(), now=NOW))
    assert a not in run(clock.fleet())["flagged"]


@needs_db
def test_a_missing_or_garbled_header_records_nothing():
    a = _agent()
    assert run(clock.record(a, None)) is None and run(clock.record(a, "soon")) is None
    assert not [r for r in run(clock.fleet())["agents"] if r["agent_id"] == a]


@needs_db
def test_the_command_poll_records_the_agents_clock():
    a = _agent()
    token = run(agent_auth.issue(a, "test"))
    fast = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
    assert run(R.poll_commands(a, authorization=f"Bearer {token}", x_agent_time=fast)) == []
    row = next(r for r in run(clock.fleet())["agents"] if r["agent_id"] == a)
    assert row["flagged"] and 290 < row["skew_s"] < 310
