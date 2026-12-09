"""Active response — the signed, two-person-approved containment command channel.

Reimplements Velociraptor's active-response *model* (not its code): request → two-person
approval → Ed25519-signed command → agent verifies + executes → result, with every step
in a hash-chained audit log. Containment only (kill/isolate/quarantine/disable); no patching.

Security properties:
- **Two-person rule** (D-027): destructive actions need >=2 *distinct* approvers, and the
  requester may not approve their own request (separation of duties).
- **Signed commands** (D-028): the server signs the exact bytes the agent verifies, so a
  command can't be forged or altered in transit.
- **Tamper-evident audit** (D-026): every lifecycle event is hash-chained.

Identity and atomicity (review fix D1.1):
- The approver / rejecter is the AUTHENTICATED principal. It used to be a free-text
  `approver` field in the request body, checked only against `requested_by` — so one admin
  could approve under two names and satisfy the two-person rule alone. The body field is
  now ignored whenever a principal exists, and refused outright when auth is required.
- Approval is ONE conditional UPDATE (append + duplicate/self-approval checks in the WHERE),
  and signing only happens if a second conditional UPDATE still finds the row pending. The
  old read-modify-write could lose a concurrent approval or sign the same command twice.
- Dispatch is ONE `UPDATE ... RETURNING`, so two overlapping polls cannot both receive the
  same command, and a result is only accepted for an action that is actually dispatched.
- The agent token check fails CLOSED: an empty configured token used to admit everyone.
"""
from __future__ import annotations

import re

import uuid
from datetime import datetime, timezone
from typing import Annotated

from fastapi import Depends, APIRouter, Header, HTTPException
from pydantic import BaseModel

from .. import agent_auth, audit, db, signing
from ..auth_guard import current_actor, current_actor_source
from ..config import settings

router = APIRouter(tags=["response"])

DESTRUCTIVE = {"process_kill", "network_isolate", "file_quarantine", "user_disable", "service_restart"}
# service_restart (A1: clears a ghost vulnerability by making the process load the patched
# library). The name is checked here AND against the agent's own allow-list: a unit name only,
# never a path, flag or shell fragment.
SERVICE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._-]{0,63}$")


class ActionIn(BaseModel):
    agent_id: str
    action_type: str
    params: dict = {}


class Approval(BaseModel):
    # Kept optional so existing clients do not get a 422, but it is NOT an identity: see
    # `_decider`. It is only a last-resort label in dev mode, recorded as unauthenticated.
    approver: str | None = None
    reason: str | None = None


class ResultIn(BaseModel):
    status: str            # completed | failed | verify_failed
    output: str | None = None


def _decider(who: str, src: str, claimed: str | None) -> tuple[str, str]:
    """Who is approving or rejecting, and how we know it. Returns (name, source).

    The authenticated principal always wins and the request body is never consulted when
    one exists — that body field WAS the two-person-rule bypass. When auth is required
    and there is no principal (the middleware should already have refused), fail closed
    instead of trusting a claim. Only in dev mode, with nothing to contradict it, is a
    header or body name accepted, and the source records that it was merely claimed.
    """
    if src.startswith("authenticated"):
        return who, src
    if settings.auth_required:
        raise HTTPException(401, "authentication required to approve or reject")
    if src == "none" and claimed:
        return claimed, "unauthenticated-body"
    return who, src


async def _approval_refusal(action_id: int, approver: str) -> None:
    """The conditional UPDATE matched nothing: work out which rule refused, and raise.

    Read AFTER the atomic attempt, purely to produce the right message; the decision
    itself was already made by the UPDATE's WHERE clause, so this read cannot race it.
    """
    act = await db.fetch_one(
        "SELECT status, requested_by FROM response_actions WHERE id=%(id)s", {"id": action_id})
    if not act:
        raise HTTPException(404, "action not found")
    if act["status"] != "pending_approval":
        raise HTTPException(409, f"action is '{act['status']}', not pending_approval")
    if approver == act["requested_by"]:
        raise HTTPException(403, "separation of duties: the requester cannot approve their own action")
    raise HTTPException(409, "this approver already approved")


# ----------------------------------------------------- request / approve ----
@router.post("/incidents/{incident_id}/actions", summary="Request a containment action")
async def request_action(incident_id: int, a: ActionIn,
                         who: Annotated[str, Depends(current_actor)] = "anonymous") -> dict:
    if a.action_type not in DESTRUCTIVE:
        raise HTTPException(400, f"unknown action_type; allowed: {sorted(DESTRUCTIVE)}")
    if a.action_type == "service_restart" and not SERVICE_NAME.match(str(a.params.get("service") or "")):
        raise HTTPException(400, "service_restart needs params.service: a unit name (letters, digits, @ . _ -)")
    requester = who or "analyst"
    # State change and its audit record commit together (review fix D1.6).
    async with db.transaction() as conn:
        row = await db.tx_execute(
            conn,
            """INSERT INTO response_actions (incident_id, agent_id, action_type, params, requested_by, nonce)
               VALUES (%(i)s,%(ag)s,%(t)s,%(p)s,%(by)s,%(n)s)
               RETURNING id, agent_id, action_type, params, status, requested_by, created_at""",
            {"i": incident_id, "ag": a.agent_id, "t": a.action_type,
             "p": __import__("json").dumps(a.params), "by": requester, "n": uuid.uuid4().hex},
        )
        await audit.append_tx(conn, row["id"], "requested", requester,
                              {"agent_id": a.agent_id, "action_type": a.action_type, "params": a.params})
    row["note"] = f"pending_approval — needs {settings.two_person_min} distinct approvers (not the requester)"
    return row


@router.post("/actions/{action_id}/approve", summary="Approve (two-person rule)")
async def approve(action_id: int, ap: Approval | None = None,
                  who: Annotated[str, Depends(current_actor)] = "anonymous",
                  src: Annotated[str, Depends(current_actor_source)] = "none") -> dict:
    approver, how = _decider(who, src, ap.approver if ap else None)

    # Signing must work BEFORE the approval that completes the quorum is recorded. It used
    # to be checked afterwards: the approval committed, signing failed (500), and the action
    # sat pending with a full quorum; the same approvers' retries got 409 "already approved",
    # so only a NEW approver could ever sign it (review finding).
    cur = await db.fetch_one("SELECT status, approvals FROM response_actions WHERE id=%(id)s", {"id": action_id})
    if (cur and cur["status"] == "pending_approval" and not signing.signing_available()
            and len(cur["approvals"] or []) + 1 >= settings.two_person_min):
        raise HTTPException(503, "command signing key unavailable: this approval would complete the quorum, "
                                 "so it is not recorded until signing works")

    # Append-if-allowed in ONE statement. Postgres row-locks the row for the UPDATE and
    # re-checks the WHERE against the latest version, so a concurrent duplicate approval
    # or a racing status change simply matches nothing — no lost update.
    async with db.transaction() as conn:
        row = await db.tx_execute(
            conn,
            """UPDATE response_actions
              SET approvals = COALESCE(approvals, '[]'::jsonb)
                              || jsonb_build_array(jsonb_build_object(
                                   'approver', %(ap)s::text, 'source', %(src)s::text, 'at', now()))
            WHERE id = %(id)s
              AND status = 'pending_approval'
              AND requested_by <> %(ap)s::text
              AND NOT COALESCE(approvals, '[]'::jsonb)
                      @> jsonb_build_array(jsonb_build_object('approver', %(ap)s::text))
        RETURNING agent_id, action_type, params, nonce, approvals""",
            {"ap": approver, "src": how, "id": action_id},
        )
        if row is not None:
            await audit.append_tx(conn, action_id, "approved", approver,
                                  {"approvals": len(row["approvals"] or []), "source": how})
    if row is None:
        # A quorum recorded before signing failed (an action stuck by the old ordering): one
        # of its approvers retrying signs it now, instead of being told "already approved".
        stuck = await db.fetch_one(
            "SELECT agent_id, action_type, params, nonce, approvals, status FROM response_actions "
            "WHERE id=%(id)s", {"id": action_id})
        if (stuck and stuck["status"] == "pending_approval"
                and len(stuck["approvals"] or []) >= settings.two_person_min
                and any(a.get("approver") == approver for a in stuck["approvals"] or [])):
            row = stuck
        else:
            await _approval_refusal(action_id, approver)
    approvals = row["approvals"] or []

    if len(approvals) < settings.two_person_min:
        return {"id": action_id, "status": "pending_approval",
                "approvals": len(approvals), "needed": settings.two_person_min}

    # Quorum reached → sign the command.
    if not signing.signing_available():
        raise HTTPException(503, "command signing key unavailable: retry once it is restored")
    payload = {
        "action_id": action_id, "agent_id": row["agent_id"], "action_type": row["action_type"],
        "params": row["params"] or {}, "nonce": row["nonce"],
        "issued_at": datetime.now(timezone.utc).isoformat(),
    }
    signed_payload, sig, pub = signing.sign_command(payload)
    # Only the approval that still finds the row pending may publish a signature. With
    # three or more approvers, two can each see a quorum; exactly one of them wins here.
    # Did the quorum come from identities we actually PROVED? In dev mode (auth off) the
    # two-person rule can only be advisory, and the record should say so, not imply more.
    verified = all(str(a.get("source", "")).startswith("authenticated") for a in approvals)
    async with db.transaction() as conn:
        won = await db.tx_execute(
            conn,
            """UPDATE response_actions SET status='approved', approved_at=now(),
                   signed_payload=%(sp)s, signature=%(sig)s, signing_pubkey=%(pub)s
                WHERE id=%(id)s AND status='pending_approval' RETURNING id""",
            {"sp": signed_payload, "sig": sig, "pub": pub, "id": action_id},
        )
        if won is not None:
            await audit.append_tx(conn, action_id, "signed", "system",
                                  {"approvals": len(approvals), "pubkey": pub, "verified_identities": verified})
    if won is None:
        return {"id": action_id, "status": "approved", "approvals": len(approvals), "signed": False,
                "note": "a concurrent approval reached quorum first; the command was signed once, by it"}
    out = {"id": action_id, "status": "approved", "approvals": len(approvals), "signed": True,
           "verified_identities": verified}
    if not verified:
        out["warning"] = ("approver identities were not authenticated (auth disabled): "
                          "the two-person rule is advisory in this mode")
    return out


@router.post("/actions/{action_id}/reject", summary="Reject an action")
async def reject(action_id: int, ap: Approval | None = None,
                 who: Annotated[str, Depends(current_actor)] = "anonymous",
                 src: Annotated[str, Depends(current_actor_source)] = "none") -> dict:
    by, how = _decider(who, src, ap.approver if ap else None)
    async with db.transaction() as conn:
        res = await db.tx_execute(
            conn,
            "UPDATE response_actions SET status='rejected', rejected_by=%(by)s "
            "WHERE id=%(id)s AND status='pending_approval' RETURNING id, status",
            {"by": by, "id": action_id},
        )
        if res:
            await audit.append_tx(conn, action_id, "rejected", by,
                                  {"reason": ap.reason if ap else None, "source": how})
    if not res:
        raise HTTPException(409, "action not pending_approval")
    return res


@router.get("/actions", summary="List response actions")
async def list_actions(status: str | None = None, agent_id: str | None = None) -> list[dict]:
    clauses, params = [], {}
    if status:
        clauses.append("status=%(s)s"); params["s"] = status
    if agent_id:
        clauses.append("agent_id=%(a)s"); params["a"] = agent_id
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    return await db.fetch(
        f"SELECT id, incident_id, agent_id, action_type, params, status, requested_by, approvals, "
        f"created_at, dispatched_at, completed_at, result FROM response_actions {where} ORDER BY created_at DESC",
        params,
    )


# --------------------------------------------------- agent command channel ---
@router.get("/v1/agents/{agent_id}/commands", summary="Agent polls for signed commands")
async def poll_commands(agent_id: str, authorization: Annotated[str | None, Header()] = None) -> list[dict]:
    # The caller must BE this agent. With the shared fleet token, any holder could claim
    # another agent's signed commands (the victim never got them) — agent_auth.py.
    await agent_auth.require_agent_as(authorization, agent_id)
    # Claim-and-read in ONE statement: a row moves approved -> dispatched exactly once, so
    # two overlapping polls can never both receive (and execute) the same command. Inside
    # an explicit transaction because db.fetch() never commits — an UPDATE through it
    # would be silently rolled back.
    async with db.transaction() as conn:
        cmds = await db.tx_fetch(
            conn,
            """UPDATE response_actions SET status='dispatched', dispatched_at=now()
                WHERE agent_id=%(a)s AND status='approved'
            RETURNING id, signed_payload, signature, signing_pubkey, approved_at""",
            {"a": agent_id},
        )
        cmds.sort(key=lambda c: c["approved_at"])      # oldest approval first, as before
        for c in cmds:
            c.pop("approved_at", None)
            await audit.append_tx(conn, c["id"], "dispatched", f"agent:{agent_id}", {})
    return cmds


@router.post("/v1/commands/{action_id}/result", summary="Agent reports command result")
async def command_result(action_id: int, r: ResultIn,
                         authorization: Annotated[str | None, Header()] = None) -> dict:
    ident = await agent_auth.authenticate(authorization)
    status = "completed" if r.status == "completed" else ("failed" if r.status == "failed" else "verify_failed")
    # Only a dispatched action can receive a result, and only from the agent it was
    # dispatched TO. Before, any id could be marked completed at any stage, and later any
    # holder of the fleet token could report any agent's action done.
    if ident.source == agent_auth.CREDENTIAL:
        owner_sql, owner = "AND agent_id = %(ag)s", ident.agent_id
    else:   # fleet token: never for an action whose agent has its own credential
        owner_sql, owner = "AND agent_id NOT IN (SELECT agent_id FROM agent_credentials)", None
    async with db.transaction() as conn:
        done = await db.tx_execute(
            conn,
            "UPDATE response_actions SET status=%(s)s, completed_at=now(), result=%(res)s "
            f"WHERE id=%(id)s AND status='dispatched' {owner_sql} RETURNING id, agent_id",
            {"s": status, "res": __import__("json").dumps({"status": r.status, "output": r.output}),
             "id": action_id, "ag": owner},
        )
        if done is not None:
            await audit.append_tx(conn, action_id, status,
                                  f"agent:{done['agent_id']}" if owner else "agent:shared-token",
                                  {"output": (r.output or "")[:500], "auth": ident.source})
    if done is None:
        raise HTTPException(409, "no dispatched action with that id for this agent (unknown, "
                                 "not yet dispatched, already reported, or another agent's)")
    return {"id": action_id, "status": status}


@router.get("/response/audit/verify", summary="Verify the action audit hash-chain")
async def verify_audit() -> dict:
    return audit.verify()
