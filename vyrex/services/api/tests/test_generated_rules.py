"""D2: generated rules are offered, and deployed only with two distinct approvers (not the importer).

DB-backed; skips without Postgres. Throwaway test database; rows use sids in 8_99x_xxx.
"""
from __future__ import annotations

import asyncio
import random

import psycopg
import pytest
from fastapi import HTTPException

from app import db, schema
from app.config import settings
from app.routers import generated_rules as G


def _db_available() -> bool:
    async def probe() -> bool:
        async with await psycopg.AsyncConnection.connect(f"{settings.postgres_dsn} connect_timeout=2") as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT 1")
        return True
    try:
        return asyncio.run(probe())
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _db_available(), reason="no Postgres available")
AUTH = "authenticated-session"


@pytest.fixture
def sid():
    schema.ensure_schema()
    s = 8_990_000 + random.randint(0, 9999)
    asyncio.run(db.execute(
        "INSERT INTO generated_rules (sid, cve_id, rule, status, offered_by) VALUES (%(s)s, 'CVE-2099-1', "
        "%(r)s, 'offered', 'importer') ON CONFLICT (sid) DO NOTHING",
        {"s": s, "r": f'alert http any any -> any any (msg:"t"; sid:{s}; rev:1;)'}))
    yield s
    asyncio.run(db.execute("DELETE FROM generated_rules WHERE sid = %(s)s", {"s": s}))


def _approve(sid, who):
    return asyncio.run(G.approve_generated(sid, who=who, src=AUTH))


def test_two_distinct_approvers_deploy_and_the_importer_cannot_approve(sid):
    with pytest.raises(HTTPException) as e:
        _approve(sid, "importer")
    assert e.value.status_code == 403
    assert _approve(sid, "alice")["status"] == "offered"
    with pytest.raises(HTTPException) as e:
        _approve(sid, "alice")
    assert e.value.status_code == 409, "one analyst cannot be both approvals"
    assert f"sid:{sid};" not in asyncio.run(G.approved_rules()), "not deployable after one approval"
    assert _approve(sid, "bob")["status"] == "approved"
    text = asyncio.run(G.approved_rules())
    assert f"sid:{sid};" in text and "approved by alice, bob" in text


def test_a_rejected_rule_is_never_exported(sid):
    asyncio.run(G.reject_generated(sid, who="carol", src=AUTH))
    with pytest.raises(HTTPException):
        _approve(sid, "alice")
    assert f"sid:{sid};" not in asyncio.run(G.approved_rules())
