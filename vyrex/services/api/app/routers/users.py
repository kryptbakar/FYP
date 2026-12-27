"""Users and role grants under the two-person rule (FR-SEC-05).

An administrator can create a user (always as a viewer) and REQUEST a role change. The
change takes effect only when ``two_person_min`` administrators approve it, none of them
the requester or the user whose role changes. Approval is one conditional UPDATE, like the
containment quorum (routers/response.py), so a concurrent duplicate cannot count twice and
the grant is applied exactly once, in the same transaction as the approval that completes
the quorum. Every step is written to the hash-chained audit log (action_id NULL; the
record names the grant).

A newly granted approver role then waits out its cooling-off period before it counts
towards a containment quorum (roles.approver_standing).
"""
from __future__ import annotations

import os
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .. import audit, db, mfa, roles
from ..auth_guard import current_actor, current_actor_source, current_role
from ..config import settings
from .auth import DEMO_PASSWORDS, MIN_PASSWORD_LEN, _hash, hash_params
from .response import _decider

router = APIRouter(tags=["users"])


class UserIn(BaseModel):
    username: str
    password: str


class RoleRequestIn(BaseModel):
    role: str
    reason: str | None = None


class Decision(BaseModel):
    reason: str | None = None


def _require_admin(how: str, role: str | None) -> None:
    if how.startswith("authenticated") and role != "admin":
        raise HTTPException(403, "admin role required for user and role management")


@router.get("/users", summary="List users, their current role and when it was granted")
async def list_users() -> list[dict]:
    rows = await db.fetch(
        """SELECT username, role, role_granted_at, created_at, password_hash, coalesce(totp_enabled, false) AS mfa, disabled_at, last_login_at,
                  (SELECT count(*) FROM sessions s WHERE s.username = u.username AND s.expires_at > now()) AS sessions
             FROM users u ORDER BY (disabled_at IS NOT NULL), username""")
    for r in rows:
        # The hash's settings, never the hash: shows who still has a legacy, weaker one
        # (upgraded automatically at their next sign-in, FR-SEC-06 c).
        alg, iters = hash_params(r.pop("password_hash") or "")
        r["password_hash_alg"], r["password_hash_iterations"] = alg, iters
        r["counts_from"] = roles.counts_from(r["role_granted_at"]) if r["role"] == "approver" else None
        r["mfa_missing"] = mfa.required_for(r["role"]) and not r["mfa"]
    return rows


@router.post("/users/{username}/disable", summary="Switch an account off: no sign-in, and its sessions end now")
async def disable(username: str, d: Decision | None = None,
                  who: Annotated[str, Depends(current_actor)] = "anonymous",
                  src: Annotated[str, Depends(current_actor_source)] = "none",
                  role: Annotated[str | None, Depends(current_role)] = None) -> dict:
    """One administrator is enough: it only takes power away. Nobody is deleted, because the audit log names them."""
    by, how = _decider(who, src, None)
    _require_admin(how, role)
    if by == username:
        raise HTTPException(403, "you cannot switch off your own account")
    async with db.transaction() as conn:
        admins = await db.tx_fetch(conn, "SELECT username FROM users WHERE role='admin' AND disabled_at IS NULL FOR UPDATE")
        if [a["username"] for a in admins] == [username]:
            raise HTTPException(409, "this is the last administrator")
        row = await db.tx_execute(conn, "UPDATE users SET disabled_at = coalesce(disabled_at, now()) WHERE username=%(u)s RETURNING username, disabled_at",
                                  {"u": username})
        if row is None:
            raise HTTPException(404, f"no user {username!r}")
        await db.tx_execute(conn, "DELETE FROM sessions WHERE username=%(u)s", {"u": username})
        await db.tx_execute(conn, "UPDATE role_grants SET status='rejected', rejected_by=%(by)s WHERE username=%(u)s AND status='pending'", {"u": username, "by": by})
        await audit.append_tx(conn, None, "user_disabled", by, {"username": username, "reason": d.reason if d else None, "source": how})
    return row


@router.post("/users/{username}/enable", summary="Switch an account on again, as a viewer (a role needs two administrators)")
async def enable(username: str,
                 who: Annotated[str, Depends(current_actor)] = "anonymous",
                 src: Annotated[str, Depends(current_actor_source)] = "none",
                 role: Annotated[str | None, Depends(current_role)] = None) -> dict:
    by, how = _decider(who, src, None)
    _require_admin(how, role)
    async with db.transaction() as conn:
        # Giving the old role back is giving a role, and that takes two administrators.
        row = await db.tx_execute(conn, """UPDATE users SET disabled_at = NULL, role = 'viewer', role_granted_at = now()
            WHERE username=%(u)s AND disabled_at IS NOT NULL RETURNING username, role""", {"u": username})
        if row is None:
            raise HTTPException(409, f"{username!r} is not switched off")
        await audit.append_tx(conn, None, "user_enabled", by, {"username": username, "role": "viewer", "source": how})
    return row


@router.post("/users", summary="Create a user (always a viewer; roles need a two-person grant)")
async def create_user(u: UserIn,
                      who: Annotated[str, Depends(current_actor)] = "anonymous",
                      src: Annotated[str, Depends(current_actor_source)] = "none",
                      role: Annotated[str | None, Depends(current_role)] = None) -> dict:
    by, how = _decider(who, src, None)
    _require_admin(how, role)
    name = u.username.strip()
    if not name or len(name) > 64 or not name.replace("-", "").replace("_", "").replace(".", "").isalnum():
        raise HTTPException(400, "username: 1-64 letters, digits, '.', '-' or '_'")
    if len(u.password) < MIN_PASSWORD_LEN or u.password in DEMO_PASSWORDS:
        raise HTTPException(400, f"password must be at least {MIN_PASSWORD_LEN} characters and not a demo password")
    salt = os.urandom(16).hex()
    async with db.transaction() as conn:
        row = await db.tx_execute(
            conn,
            """INSERT INTO users (username, password_hash, salt, role, role_granted_at)
               VALUES (%(u)s, %(h)s, %(s)s, 'viewer', now())
               ON CONFLICT (username) DO NOTHING RETURNING username, role""",
            {"u": name, "h": _hash(u.password, salt), "s": salt})
        if row is not None:
            await audit.append_tx(conn, None, "user_created", by, {"username": name, "role": "viewer", "source": how})
    if row is None:
        raise HTTPException(409, f"user {name!r} already exists")
    return row


@router.post("/users/{username}/role-requests", summary="Request a role change (needs two other admins)")
async def request_role(username: str, r: RoleRequestIn,
                       who: Annotated[str, Depends(current_actor)] = "anonymous",
                       src: Annotated[str, Depends(current_actor_source)] = "none",
                       role: Annotated[str | None, Depends(current_role)] = None) -> dict:
    by, how = _decider(who, src, None)
    _require_admin(how, role)
    if r.role not in roles.ROLES:
        raise HTTPException(400, f"unknown role; one of {list(roles.ROLES)}")
    if by == username:
        raise HTTPException(403, "separation of duties: nobody may request a role for themselves")
    async with db.transaction() as conn:
        target = await db.tx_execute(conn, "SELECT role, disabled_at FROM users WHERE username=%(u)s FOR UPDATE", {"u": username})
        if target is None:
            raise HTTPException(404, f"no user {username!r}")
        if target["disabled_at"]:
            raise HTTPException(409, f"{username}'s account is switched off")
        if target["role"] == r.role:
            raise HTTPException(409, f"{username} already has the {r.role} role")
        busy = await db.tx_execute(
            conn, "SELECT id FROM role_grants WHERE username=%(u)s AND status='pending'", {"u": username})
        if busy is not None:
            raise HTTPException(409, f"role request #{busy['id']} for {username} is still pending")
        row = await db.tx_execute(
            conn,
            """INSERT INTO role_grants (username, role, requested_by, reason)
               VALUES (%(u)s, %(r)s, %(by)s, %(why)s)
               RETURNING id, username, role, requested_by, status, created_at""",
            {"u": username, "r": r.role, "by": by, "why": r.reason})
        await audit.append_tx(conn, None, "role_requested", by,
                              {"grant_id": row["id"], "username": username, "from": target["role"],
                               "to": r.role, "source": how})
    row["note"] = (f"pending — needs {settings.two_person_min} administrators other than "
                   f"{by} and {username}")
    return row


@router.get("/roles", summary="How roles are given on this site")
async def role_rules() -> dict:
    admins = await roles.admin_count()
    need = settings.two_person_min
    return {"roles": list(roles.ROLES), "admins": admins, "needed": need, "enough_admins": admins >= need + 1,
            "cooling_off_h": settings.approver_cooling_off_h, "password_min": MIN_PASSWORD_LEN, "mfa_required": sorted(settings.mfa_roles) if settings.mfa_enforced else []}


@router.get("/role-requests", summary="List role requests")
async def list_role_requests(status: str | None = None) -> list[dict]:
    where, params = ("WHERE status=%(s)s", {"s": status}) if status else ("", {})
    return await db.fetch(f"SELECT * FROM role_grants {where} ORDER BY created_at DESC", params)


@router.post("/role-requests/{grant_id}/approve", summary="Approve a role request (two-person rule)")
async def approve_role(grant_id: int,
                       who: Annotated[str, Depends(current_actor)] = "anonymous",
                       src: Annotated[str, Depends(current_actor_source)] = "none",
                       role: Annotated[str | None, Depends(current_role)] = None) -> dict:
    by, how = _decider(who, src, None)
    _require_admin(how, role)
    async with db.transaction() as conn:
        row = await db.tx_execute(
            conn,
            """UPDATE role_grants
                  SET approvals = approvals || jsonb_build_array(jsonb_build_object(
                                    'approver', %(by)s::text, 'source', %(src)s::text, 'at', now()))
                WHERE id = %(id)s AND status = 'pending'
                  AND requested_by <> %(by)s::text AND username <> %(by)s::text
                  AND NOT approvals @> jsonb_build_array(jsonb_build_object('approver', %(by)s::text))
            RETURNING id, username, role, approvals""",
            {"by": by, "src": how, "id": grant_id})
        if row is not None:
            await audit.append_tx(conn, None, "role_approved", by,
                                  {"grant_id": grant_id, "approvals": len(row["approvals"]), "source": how})
            if len(row["approvals"]) >= settings.two_person_min:
                won = await db.tx_execute(
                    conn, "UPDATE role_grants SET status='granted', granted_at=now() "
                          "WHERE id=%(id)s AND status='pending' RETURNING id", {"id": grant_id})
                if won is not None:
                    await db.tx_execute(
                        conn, "UPDATE users SET role=%(r)s, role_granted_at=now() WHERE username=%(u)s "
                              "RETURNING username", {"r": row["role"], "u": row["username"]})
                    verified = all(str(a.get("source", "")).startswith("authenticated") for a in row["approvals"])
                    await audit.append_tx(conn, None, "role_granted", "system",
                                          {"grant_id": grant_id, "username": row["username"], "role": row["role"],
                                           "approvers": [a["approver"] for a in row["approvals"]],
                                           "verified_identities": verified})
                    return {"id": grant_id, "status": "granted", "username": row["username"], "role": row["role"],
                            "approvals": len(row["approvals"]), "verified_identities": verified}
    if row is None:
        g = await db.fetch_one("SELECT status, requested_by, username FROM role_grants WHERE id=%(id)s", {"id": grant_id})
        if g is None:
            raise HTTPException(404, "role request not found")
        if g["status"] != "pending":
            raise HTTPException(409, f"role request is '{g['status']}', not pending")
        if by in (g["requested_by"], g["username"]):
            raise HTTPException(403, "separation of duties: the requester and the user whose role "
                                     "changes cannot approve it")
        raise HTTPException(409, "this administrator already approved")
    return {"id": grant_id, "status": "pending", "approvals": len(row["approvals"]),
            "needed": settings.two_person_min}


@router.post("/role-requests/{grant_id}/reject", summary="Reject a role request")
async def reject_role(grant_id: int, d: Decision | None = None,
                      who: Annotated[str, Depends(current_actor)] = "anonymous",
                      src: Annotated[str, Depends(current_actor_source)] = "none",
                      role: Annotated[str | None, Depends(current_role)] = None) -> dict:
    by, how = _decider(who, src, None)
    _require_admin(how, role)
    async with db.transaction() as conn:
        row = await db.tx_execute(
            conn, "UPDATE role_grants SET status='rejected', rejected_by=%(by)s "
                  "WHERE id=%(id)s AND status='pending' RETURNING id, status",
            {"by": by, "id": grant_id})
        if row is not None:
            await audit.append_tx(conn, None, "role_rejected", by,
                                  {"grant_id": grant_id, "reason": d.reason if d else None, "source": how})
    if row is None:
        raise HTTPException(409, "role request not pending")
    return row

