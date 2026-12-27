"""The two-person rule, the signed command channel, and their race conditions (D1.1).

What these pin down:

* The approver is the AUTHENTICATED principal. The request body used to name the
  approver, so one admin could approve under two names and satisfy the rule alone.
* Approval, signing and dispatch are each a single conditional UPDATE, so concurrent
  requests cannot lose an approval, sign a command twice, or hand one command to two
  overlapping polls.
* Results are only accepted for dispatched actions, and the agent token fails closed.

DB-backed tests need a live Postgres and skip cleanly without one, like
test_db_transaction.py. They create their own rows; run them against a throwaway
database, never the demo one, because `action_audit` is an append-only hash chain.
Handlers are called directly with plain identity strings — that is what the
`current_actor` / `current_actor_source` dependencies resolve to at runtime.
"""
from __future__ import annotations

import asyncio
import uuid

import psycopg
import pytest
from fastapi import HTTPException

from app import db, schema
from app.config import settings
from app.routers import response as R

AUTH = "authenticated:session"
CLAIMED = "unauthenticated-header"


def _db_available() -> bool:
    async def probe() -> bool:
        async with await psycopg.AsyncConnection.connect(
            f"{settings.postgres_dsn} connect_timeout=2"
        ) as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT 1")
        return True

    try:
        return asyncio.run(probe())
    except Exception:
        return False


needs_db = pytest.mark.skipif(not _db_available(), reason="no Postgres available")


@pytest.fixture(scope="module", autouse=True)
def _schema():
    if _db_available():
        schema.ensure_schema()


def _new_action(requested_by: str = "alice") -> int:
    row = asyncio.run(db.execute(
        """INSERT INTO response_actions (agent_id, action_type, params, requested_by, nonce)
           VALUES (%(ag)s, 'process_kill', '{"pid": 4242}', %(by)s, %(n)s) RETURNING id""",
        {"ag": f"agent-test-{uuid.uuid4().hex[:6]}", "by": requested_by, "n": uuid.uuid4().hex},
    ))
    return row["id"]


def _row(action_id: int) -> dict:
    return asyncio.run(db.fetch_one("SELECT * FROM response_actions WHERE id=%(id)s", {"id": action_id}))


def _approve(action_id: int, who: str, src: str = AUTH, body: str | None = None):
    return asyncio.run(R.approve(action_id, R.Approval(approver=body), who=who, src=src, role="approver"))


def _audit_events(action_id: int, event: str) -> int:
    rows = asyncio.run(db.fetch(
        "SELECT count(*) AS n FROM action_audit WHERE action_id=%(id)s AND event=%(e)s",
        {"id": action_id, "e": event}))
    return rows[0]["n"]


# ------------------------------------------------------------- identity binding ---
@needs_db
def test_one_admin_cannot_approve_twice_by_renaming_in_the_body():
    """THE bypass. Same authenticated admin, two different names in the body."""
    aid = _new_action()
    _approve(aid, who="bob", body="mallory")
    with pytest.raises(HTTPException) as e:
        _approve(aid, who="bob", body="carol")
    assert e.value.status_code == 409
    r = _row(aid)
    assert r["status"] == "pending_approval"
    assert [a["approver"] for a in r["approvals"]] == ["bob"], "the body name must never be recorded"


@needs_db
def test_requester_cannot_approve_their_own_action():
    aid = _new_action(requested_by="alice")
    with pytest.raises(HTTPException) as e:
        _approve(aid, who="alice")
    assert e.value.status_code == 403


@needs_db
def test_two_distinct_authenticated_approvers_sign_the_command():
    aid = _new_action()
    first = _approve(aid, who="bob")
    assert first["status"] == "pending_approval" and first["approvals"] == 1
    second = _approve(aid, who="carol")
    assert second["signed"] is True and second["verified_identities"] is True
    assert "warning" not in second
    r = _row(aid)
    assert r["status"] == "approved" and r["signature"] and r["signed_payload"]
    assert {a["source"] for a in r["approvals"]} == {AUTH}


@needs_db
def test_auth_required_refuses_a_claimed_identity(monkeypatch):
    """Belt and braces: the middleware should refuse first, but if a claimed identity
    ever reaches the handler with auth on, it must fail closed, not be trusted."""
    monkeypatch.setattr(settings, "api_auth_required", True)
    aid = _new_action()
    with pytest.raises(HTTPException) as e:
        _approve(aid, who="bob", src=CLAIMED)
    assert e.value.status_code == 401
    assert _row(aid)["approvals"] == []


@needs_db
def test_dev_mode_quorum_is_recorded_as_unverified():
    """With auth off the rule can only be advisory. The record must say so rather than
    present a claimed quorum as a proven one."""
    aid = _new_action()
    _approve(aid, who="bob", src=CLAIMED)
    out = _approve(aid, who="carol", src=CLAIMED)
    assert out["signed"] is True
    assert out["verified_identities"] is False and "advisory" in out["warning"]


@needs_db
def test_reject_records_the_authenticated_identity_not_the_body():
    aid = _new_action()
    asyncio.run(R.reject(aid, R.Approval(approver="someone-else", reason="no"), who="bob", src=AUTH, role="approver"))
    r = _row(aid)
    assert r["status"] == "rejected" and r["rejected_by"] == "bob"


# ------------------------------------------------------------- race conditions ---
async def _race(coros):
    return await asyncio.gather(*coros, return_exceptions=True)


@needs_db
def test_concurrent_approvals_sign_exactly_once():
    """Three approvers at once with a quorum of two: two of them can each see a quorum,
    but only one may sign. Repeated, because a race that is lost once is not proof."""
    for _ in range(5):
        aid = _new_action()
        results = asyncio.run(_race([R.approve(aid, R.Approval(), who=w, src=AUTH, role="approver")
                                     for w in ("bob", "carol", "dave")]))
        signed = [r for r in results if isinstance(r, dict) and r.get("signed") is True]
        assert len(signed) == 1, results
        assert _audit_events(aid, "signed") == 1
        assert _row(aid)["status"] == "approved"


@needs_db
def test_concurrent_duplicate_approval_counts_once():
    """The old read-modify-write let the same approver land twice under a race."""
    aid = _new_action()
    results = asyncio.run(_race([R.approve(aid, R.Approval(), who="bob", src=AUTH, role="approver") for _ in range(6)]))
    assert sum(isinstance(r, dict) for r in results) == 1
    assert all(isinstance(r, HTTPException) and r.status_code == 409 for r in results if not isinstance(r, dict))
    assert len(_row(aid)["approvals"]) == 1


@needs_db
def test_overlapping_polls_dispatch_each_command_once():
    aid = _new_action()
    _approve(aid, who="bob")
    _approve(aid, who="carol")
    agent = _row(aid)["agent_id"]
    bearer = f"Bearer {settings.ingest_agent_token}"
    got = asyncio.run(_race([R.poll_commands(agent, authorization=bearer) for _ in range(4)]))
    ids = [c["id"] for batch in got for c in batch]
    assert ids == [aid], f"command handed out {len(ids)} times"
    assert set(got[[i for i, b in enumerate(got) if b][0]][0]) == {
        "id", "signed_payload", "signature", "signing_pubkey"}, "agent-facing shape unchanged"
    assert _row(aid)["status"] == "dispatched"


@needs_db
def test_result_is_accepted_only_for_a_dispatched_action():
    aid = _new_action()
    bearer = f"Bearer {settings.ingest_agent_token}"
    res = R.ResultIn(status="completed", output="killed pid 4242")
    with pytest.raises(HTTPException) as e:          # still pending: never approved
        asyncio.run(R.command_result(aid, res, authorization=bearer))
    assert e.value.status_code == 409
    _approve(aid, who="bob")
    _approve(aid, who="carol")
    asyncio.run(R.poll_commands(_row(aid)["agent_id"], authorization=bearer))
    assert asyncio.run(R.command_result(aid, res, authorization=bearer))["status"] == "completed"
    with pytest.raises(HTTPException):               # a second report cannot overwrite it
        asyncio.run(R.command_result(aid, R.ResultIn(status="failed"), authorization=bearer))
    assert _row(aid)["status"] == "completed"


# --------------------------------------------------------------- agent token ---
# Moved from the old synchronous `_require_agent` to app/agent_auth.py (per-agent
# credentials); the two properties pinned here are unchanged. The DB lookup is stubbed so
# these still run without a database.
def _no_credentials(monkeypatch):
    from app import agent_auth

    async def none(*a, **k):
        return None
    monkeypatch.setattr(agent_auth.db, "fetch_one", none)
    return agent_auth


def test_agent_token_fails_closed_when_unset(monkeypatch):
    """It used to be `if token and ...`: an unset token admitted every caller."""
    agent_auth = _no_credentials(monkeypatch)
    monkeypatch.setattr(settings, "ingest_agent_token", "")
    for presented in (None, "", "Bearer ", "Bearer anything"):
        with pytest.raises(HTTPException) as e:
            asyncio.run(agent_auth.authenticate(presented))
        assert e.value.status_code == 401


def test_agent_token_accepts_only_the_exact_bearer(monkeypatch):
    agent_auth = _no_credentials(monkeypatch)
    monkeypatch.setattr(settings, "ingest_agent_token", "s3cret")
    monkeypatch.setattr(settings, "agent_shared_token_allowed", True)
    assert asyncio.run(agent_auth.authenticate("Bearer s3cret")).source == agent_auth.SHARED
    for wrong in (None, "s3cret", "Bearer s3cret ", "bearer s3cret", "Bearer other"):
        with pytest.raises(HTTPException):
            asyncio.run(agent_auth.authenticate(wrong))


# ------------------------------- signing failure at quorum (review finding) ----
@needs_db
def test_the_quorum_approval_is_not_recorded_while_signing_is_unavailable(monkeypatch):
    from app import signing
    real = signing.signing_available
    aid = _new_action()
    _approve(aid, "bob")
    monkeypatch.setattr(signing, "signing_available", lambda: False)
    with pytest.raises(HTTPException) as e:
        _approve(aid, "carol")
    assert e.value.status_code == 503
    assert len(_row(aid)["approvals"]) == 1, "the quorum-completing approval was not recorded"
    monkeypatch.setattr(signing, "signing_available", real)
    out = _approve(aid, "carol")                           # key restored: the same person retries
    assert out["signed"] is True and _row(aid)["status"] == "approved"


@needs_db
def test_an_action_stuck_with_a_full_quorum_is_signed_when_an_approver_retries():
    """Actions left pending with a full quorum by the old ordering must not need a third admin."""
    aid = _new_action()
    asyncio.run(db.execute(
        """UPDATE response_actions SET approvals = '[{"approver":"bob","source":"authenticated:session"},
                                                     {"approver":"carol","source":"authenticated:session"}]'::jsonb
           WHERE id = %(id)s""", {"id": aid}))
    out = _approve(aid, "bob")
    assert out["signed"] is True and _row(aid)["status"] == "approved"
    with pytest.raises(HTTPException) as e:
        _approve(aid, "dave")                              # not pending any more
    assert e.value.status_code in (409, 404)
