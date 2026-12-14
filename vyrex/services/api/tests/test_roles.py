"""FR-SEC-05: separation of approval and administration.

Fit criterion: (a) an administrator without the approver role is refused an approval
(403); (b) a role grant with one approval does not take effect; (c) an approver role
granted less than 24 h earlier does not count towards a quorum. Also pinned: the current
role is read on every request (FR-SEC-06 b), and the bootstrap command stops working once
the site has enough administrators.

DB-backed: run against the throwaway database only (scripts/test-live.sh api).
"""
from __future__ import annotations

import asyncio
import uuid

import psycopg
import pytest
from fastapi import HTTPException

from app import audit, auth_guard, db, roles, schema
from app.config import settings
from app.routers import response as R
from app.routers import users as U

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
run = asyncio.run


@pytest.fixture(scope="module", autouse=True)
def _schema():
    if _db_available():
        schema.ensure_schema()


def _user(role: str, granted_hours_ago: float | None = None) -> str:
    name = f"u-{role}-{uuid.uuid4().hex[:6]}"
    run(db.execute(
        """INSERT INTO users (username, password_hash, salt, role, role_granted_at)
           VALUES (%(u)s, 'x', 'x', %(r)s,
                   CASE WHEN %(h)s::float IS NULL THEN NULL ELSE now() - make_interval(secs => %(h)s * 3600) END)
           RETURNING username""",
        {"u": name, "r": role, "h": granted_hours_ago}))
    return name


def _action() -> int:
    return run(db.execute(
        """INSERT INTO response_actions (agent_id, action_type, params, requested_by, nonce)
           VALUES (%(ag)s, 'process_kill', '{"pid": 1}', 'alice', %(n)s) RETURNING id""",
        {"ag": f"agent-roles-{uuid.uuid4().hex[:6]}", "n": uuid.uuid4().hex}))["id"]


def _role(name: str) -> str:
    return run(db.fetch_one("SELECT role FROM users WHERE username=%(u)s", {"u": name}))["role"]


# ------------------------------------------------------------------ (a)
@needs_db
def test_an_administrator_is_refused_an_approval():
    admin = _user("admin")
    with pytest.raises(HTTPException) as e:
        run(R.approve(_action(), R.Approval(), who=admin, src=AUTH, role="admin"))
    assert e.value.status_code == 403 and "administrators may not approve" in e.value.detail


@needs_db
def test_an_analyst_is_refused_an_approval_and_a_rejection():
    analyst = _user("analyst")
    aid = _action()
    with pytest.raises(HTTPException) as e:
        run(R.approve(aid, R.Approval(), who=analyst, src=AUTH, role="analyst"))
    assert e.value.status_code == 403
    with pytest.raises(HTTPException) as e:
        run(R.reject(aid, R.Approval(), who=analyst, src=AUTH, role="analyst"))
    assert e.value.status_code == 403


@needs_db
def test_an_administrator_may_still_reject():
    admin = _user("admin")
    assert run(R.reject(_action(), R.Approval(reason="no"), who=admin, src=AUTH, role="admin"))["status"] == "rejected"


@needs_db
def test_a_role_held_only_in_a_stale_session_does_not_count():
    """The session says approver; the users table no longer does: refused."""
    demoted = _user("viewer")
    with pytest.raises(HTTPException) as e:
        run(R.approve(_action(), R.Approval(), who=demoted, src=AUTH, role="approver"))
    assert e.value.status_code == 403


# ------------------------------------------------------------------ (b)
@needs_db
def test_a_role_grant_needs_two_administrators_besides_the_requester_and_target():
    a1, a2, a3 = _user("admin"), _user("admin"), _user("admin")
    target = _user("viewer")
    req = run(U.request_role(target, U.RoleRequestIn(role="approver", reason="new on-call"),
                             who=a1, src=AUTH, role="admin"))
    gid = req["id"]
    for who, code in ((a1, 403), (target, 403)):               # requester, target
        with pytest.raises(HTTPException) as e:
            run(U.approve_role(gid, who=who, src=AUTH, role="admin"))
        assert e.value.status_code == code
    one = run(U.approve_role(gid, who=a2, src=AUTH, role="admin"))
    assert one["status"] == "pending" and _role(target) == "viewer"      # one approval: no effect
    with pytest.raises(HTTPException) as e:
        run(U.approve_role(gid, who=a2, src=AUTH, role="admin"))         # the same admin again
    assert e.value.status_code == 409
    two = run(U.approve_role(gid, who=a3, src=AUTH, role="admin"))
    assert two["status"] == "granted" and two["verified_identities"] is True
    assert _role(target) == "approver"
    events = run(db.fetch("SELECT event FROM action_audit WHERE record->'detail'->>'grant_id' = %(g)s "
                          "ORDER BY seq", {"g": str(gid)}))
    assert [e["event"] for e in events] == ["role_requested", "role_approved", "role_approved", "role_granted"]
    assert audit.verify()["ok"]


@needs_db
def test_only_administrators_manage_roles_and_nobody_requests_their_own():
    approver, target, a1 = _user("approver"), _user("viewer"), _user("admin")
    with pytest.raises(HTTPException) as e:
        run(U.request_role(target, U.RoleRequestIn(role="admin"), who=approver, src=AUTH, role="approver"))
    assert e.value.status_code == 403
    with pytest.raises(HTTPException) as e:
        run(U.request_role(a1, U.RoleRequestIn(role="viewer"), who=a1, src=AUTH, role="admin"))
    assert e.value.status_code == 403


@needs_db
def test_one_pending_request_per_user_and_reject_closes_it():
    a1, a2, target = _user("admin"), _user("admin"), _user("viewer")
    gid = run(U.request_role(target, U.RoleRequestIn(role="analyst"), who=a1, src=AUTH, role="admin"))["id"]
    with pytest.raises(HTTPException) as e:
        run(U.request_role(target, U.RoleRequestIn(role="admin"), who=a2, src=AUTH, role="admin"))
    assert e.value.status_code == 409
    assert run(U.reject_role(gid, U.Decision(reason="not needed"), who=a2, src=AUTH, role="admin"))["status"] == "rejected"
    with pytest.raises(HTTPException) as e:
        run(U.approve_role(gid, who=a2, src=AUTH, role="admin"))
    assert e.value.status_code == 409


@needs_db
def test_created_users_start_as_viewers():
    a1 = _user("admin")
    name = f"new-{uuid.uuid4().hex[:6]}"
    assert run(U.create_user(U.UserIn(username=name, password="a long enough passphrase"),
                             who=a1, src=AUTH, role="admin"))["role"] == "viewer"
    with pytest.raises(HTTPException) as e:
        run(U.create_user(U.UserIn(username=f"x{name}", password="vyrex"), who=a1, src=AUTH, role="admin"))
    assert e.value.status_code == 400


# ------------------------------------------------------------------ (c)
@needs_db
def test_a_fresh_approver_does_not_count_until_the_cooling_off_has_passed():
    fresh = _user("approver", granted_hours_ago=1)
    aid = _action()
    with pytest.raises(HTTPException) as e:
        run(R.approve(aid, R.Approval(), who=fresh, src=AUTH, role="approver"))
    assert e.value.status_code == 403 and "counts towards a quorum only after" in e.value.detail
    assert run(R.list_actions())  # (listing still works)
    seasoned = _user("approver", granted_hours_ago=settings.approver_cooling_off_h + 1)
    assert run(R.approve(aid, R.Approval(), who=seasoned, src=AUTH, role="approver"))["approvals"] == 1


@needs_db
def test_an_identity_provider_approver_starts_its_clock_when_first_seen():
    name = f"idp-{uuid.uuid4().hex[:6]}"
    why = run(roles.approver_standing(name, "approver", "authenticated:header"))
    assert why and "only after" in why
    run(db.execute("UPDATE idp_role_seen SET first_seen = now() - interval '25 hours' "
                   "WHERE username=%(u)s RETURNING username", {"u": name}))
    assert run(roles.approver_standing(name, "approver", "authenticated:header")) is None


# ------------------------------------------------------------------ current role, bootstrap
@needs_db
def test_the_session_carries_the_current_role_not_the_login_snapshot():
    name = _user("admin")
    tok = uuid.uuid4().hex
    run(db.execute("INSERT INTO sessions (token, username, role, expires_at) "
                   "VALUES (%(t)s, %(u)s, 'admin', now() + interval '1 hour')",
                   {"t": auth_guard.session_key(tok), "u": name}))

    class _Req:
        headers = {"authorization": f"Bearer {tok}"}

    assert run(auth_guard.resolve_principal(_Req())).role == "admin"
    run(db.execute("UPDATE users SET role='viewer' WHERE username=%(u)s RETURNING username", {"u": name}))
    assert run(auth_guard.resolve_principal(_Req())).role == "viewer"


@needs_db
def test_bootstrap_refuses_once_the_site_has_enough_administrators(monkeypatch):
    for _ in range(settings.two_person_min + 1):
        _user("admin")
    with pytest.raises(PermissionError):
        run(roles.bootstrap_set(_user("viewer"), "admin"))
