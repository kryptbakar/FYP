"""FR-RSP-07: approval expiry and the re-check made when the quorum is reached.

Fit criterion: an action pending longer than the expiry cannot be approved (409) and is
closed with the reason; revoking the agent credential before the second approval prevents
signing. Also pinned: a closed incident and a site allow-list narrowed after the request
both stop signing, and fixing the cause lets an approver's retry sign.

DB-backed, like test_response_two_person.py: run against a throwaway database only.
"""
from __future__ import annotations

import asyncio
import uuid

import psycopg
import pytest
from fastapi import HTTPException

from app import agent_auth, db, schema
from app.config import settings
from app.routers import response as R

AUTH = "authenticated:session"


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


needs_db = pytest.mark.skipif(not _db_available(), reason="no Postgres available")


@pytest.fixture(scope="module", autouse=True)
def _schema():
    if _db_available():
        schema.ensure_schema()


def _row(action_id: int) -> dict:
    return asyncio.run(db.fetch_one("SELECT * FROM response_actions WHERE id=%(id)s", {"id": action_id}))


def _audit_events(action_id: int, event: str) -> int:
    rows = asyncio.run(db.fetch(
        "SELECT count(*) AS n FROM action_audit WHERE action_id=%(id)s AND event=%(e)s",
        {"id": action_id, "e": event}))
    return rows[0]["n"]


def _action(agent_id: str | None = None, incident_id: int | None = None, kind: str = "process_kill") -> int:
    row = asyncio.run(db.execute(
        """INSERT INTO response_actions (incident_id, agent_id, action_type, params, requested_by, nonce)
           VALUES (%(i)s, %(ag)s, %(t)s, '{"pid": 4242}', 'alice', %(n)s) RETURNING id""",
        {"i": incident_id, "ag": agent_id or f"agent-exp-{uuid.uuid4().hex[:6]}", "t": kind,
         "n": uuid.uuid4().hex}))
    return row["id"]


def _incident(status: str) -> int:
    return asyncio.run(db.execute(
        "INSERT INTO incidents (title, status, created_by) VALUES ('expiry test', %(s)s, 'test') RETURNING id",
        {"s": status}))["id"]


def _approve(action_id: int, who: str):
    return asyncio.run(R.approve(action_id, R.Approval(), who=who, src=AUTH, role="approver"))


def _age(action_id: int, hours: float) -> None:
    asyncio.run(db.execute(
        "UPDATE response_actions SET created_at = now() - make_interval(secs => %(s)s) "
        "WHERE id=%(id)s RETURNING id", {"s": hours * 3600, "id": action_id}))


@needs_db
def test_an_action_pending_past_the_expiry_is_closed_and_cannot_be_approved():
    aid = _action()
    _age(aid, settings.action_expiry_hours + 0.5)
    with pytest.raises(HTTPException) as e:
        _approve(aid, "bob")
    assert e.value.status_code == 409 and "expired" in e.value.detail
    row = _row(aid)
    assert row["status"] == "expired" and row["closed_reason"].startswith("expired")
    assert row["signature"] is None and _audit_events(aid, "expired") == 1


@needs_db
def test_an_action_just_inside_the_expiry_is_still_approvable():
    aid = _action()
    _age(aid, settings.action_expiry_hours - 0.25)
    assert _approve(aid, "bob")["status"] == "pending_approval"


@needs_db
def test_listing_closes_expired_actions_too():
    aid = _action()
    _age(aid, settings.action_expiry_hours + 1)
    listed = {a["id"]: a for a in asyncio.run(R.list_actions())}
    assert listed[aid]["status"] == "expired" and listed[aid]["closed_reason"]


@needs_db
def test_revoking_the_agent_credential_before_the_second_approval_prevents_signing():
    agent = f"agent-exp-{uuid.uuid4().hex[:6]}"
    asyncio.run(agent_auth.issue(agent, "test"))
    aid = _action(agent)
    _approve(aid, "bob")
    asyncio.run(agent_auth.revoke(agent))
    with pytest.raises(HTTPException) as e:
        _approve(aid, "carol")
    assert e.value.status_code == 409 and "revoked" in e.value.detail
    row = _row(aid)
    assert row["status"] == "pending_approval" and row["signature"] is None
    assert _audit_events(aid, "signing_refused") == 1
    # Re-enrolling the agent fixes the cause; an approver retrying now signs it once.
    asyncio.run(agent_auth.issue(agent, "test"))
    out = _approve(aid, "carol")
    assert out["signed"] is True and _row(aid)["status"] == "approved"


@needs_db
def test_an_unenrolled_agent_is_refused_when_the_fleet_token_is_not_allowed(monkeypatch):
    monkeypatch.setattr(settings, "agent_shared_token_allowed", False)
    aid = _action()
    _approve(aid, "bob")
    with pytest.raises(HTTPException) as e:
        _approve(aid, "carol")
    assert e.value.status_code == 409 and "no credential" in e.value.detail
    assert _row(aid)["signature"] is None


@needs_db
def test_a_resolved_incident_stops_signing():
    inc = _incident("open")
    aid = _action(incident_id=inc)
    _approve(aid, "bob")
    asyncio.run(db.execute("UPDATE incidents SET status='resolved' WHERE id=%(i)s RETURNING id", {"i": inc}))
    with pytest.raises(HTTPException) as e:
        _approve(aid, "carol")
    assert e.value.status_code == 409 and "resolved" in e.value.detail
    assert _row(aid)["signature"] is None


@needs_db
def test_an_open_incident_and_a_valid_credential_sign_normally():
    agent = f"agent-exp-{uuid.uuid4().hex[:6]}"
    asyncio.run(agent_auth.issue(agent, "test"))
    aid = _action(agent, incident_id=_incident("in_progress"))
    _approve(aid, "bob")
    assert _approve(aid, "carol")["signed"] is True


@needs_db
def test_narrowing_the_site_allow_list_stops_a_pending_action(monkeypatch):
    aid = _action(kind="process_kill")
    _approve(aid, "bob")
    monkeypatch.setattr(settings, "response_allowed_actions", "network_isolate")
    with pytest.raises(HTTPException) as e:
        _approve(aid, "carol")
    assert e.value.status_code == 409 and "no longer allowed" in e.value.detail
    assert _row(aid)["signature"] is None


def test_the_allow_list_ignores_unknown_names_and_defaults_to_every_type(monkeypatch):
    monkeypatch.setattr(settings, "response_allowed_actions", "")
    assert R.allowed_actions() == R.KNOWN            # containments and their reversals
    monkeypatch.setattr(settings, "response_allowed_actions", "network_isolate, rm_rf ,process_kill")
    # key rollover (FR-SEC-07) is not containment: a containment allow-list never blocks it
    assert R.allowed_actions() == {"network_isolate", "process_kill"} | R.KEY_LIFECYCLE


def test_a_request_for_a_type_the_site_does_not_allow_is_refused(monkeypatch):
    monkeypatch.setattr(settings, "response_allowed_actions", "network_isolate")
    with pytest.raises(HTTPException) as e:
        asyncio.run(R.request_action(1, R.ActionIn(agent_id="a", action_type="process_kill"), who="alice"))
    assert e.value.status_code == 403
