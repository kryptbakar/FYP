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

Expiry and re-check at signing (FR-RSP-07):
- A request still pending after ``ACTION_EXPIRY_HOURS`` (default 4) is closed as ``expired``
  with its reason, and can no longer be approved (409). Hours-old approvals were otherwise
  still valid against a host whose situation had changed.
- When the quorum is reached, and in the same transaction that signs, the API re-checks that
  the incident is still open, that the target agent's credential is still valid and that
  the action type is still allowed by this site. If not, nothing is signed (409), the
  reason goes into the audit chain, and the action stays pending until it expires or is
  rejected. The incident and credential rows are share-locked, so a revocation cannot slip
  in between the check and the signature.

Commands that end by themselves (`ip_block`, `session_pause`; timed.py) use this same channel. A
person who asks for one still needs two approvers; the engine (autodefense.py) may sign one
itself under a policy two people set. `issue_signed` is the only way a command gets signed
without a quorum, and it refuses every type that is not in its short list.
"""
from __future__ import annotations

import json
import posixpath
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Annotated

from fastapi import Depends, APIRouter, Header, HTTPException, Query, Request
from pydantic import BaseModel

from .. import agent_auth, anchors, audit, clock, db, reach, roles, signing, timed
from ..auth_guard import current_actor, current_actor_source, current_mfa, current_role
from ..config import settings

router = APIRouter(tags=["response"])

DESTRUCTIVE = {"process_kill", "network_isolate", "file_quarantine", "user_disable", "service_restart"}
# service_restart (A1: clears a ghost vulnerability by making the process load the patched
# library). The name is checked here AND against the agent's own allow-list: a unit name only,
# never a path, flag or shell fragment.
SERVICE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._-]{0,63}$")
OPEN_INCIDENT = {"open", "in_progress"}


# FR-RSP-08: each reversible containment has a reversal, requested AGAINST the original
# action (params.reverses = its id) and approved under the same two-person rule. The server
# copies the target from the original (the reversal cannot point somewhere else) and links
# the two in the audit chain in both directions.
REVERSALS = {"network_release": "network_isolate", "file_restore": "file_quarantine",
             "user_enable": "user_disable", "rollback_undo": "file_rollback"}
REVERSAL_TARGET = {"file_restore": "path", "user_enable": "user", "rollback_undo": "path"}   # param copied from the original
# FR-SEC-07 (a): command-key rollover, in-band (agent/keyset.go). key_trust adds a key the
# agent will accept; key_retire removes one permanently. Signed by a key the agent already
# trusts and approved by two people like any action; not containment, so a site's
# RESPONSE_ALLOWED_ACTIONS cannot accidentally block a rollover.
KEY_LIFECYCLE = {"key_trust", "key_retire"}
# Containment that undoes itself, putting a file back (agent/mend.go), and standing orders
# (agent/reflex.go). Two people, like the rest, when a person asks.
DEFENSE = set(timed.TIMED) | {"file_rollback", "baseline_accept", "reflex_arm"}
KNOWN = DESTRUCTIVE | set(REVERSALS) | KEY_LIFECYCLE | DEFENSE
# What may be signed without a quorum: what ends by itself, ending it early, and a fire drill.
WITHOUT_QUORUM = set(timed.TIMED) | set(timed.UNDO.values()) | {"drill"}


def _ed25519_b64(v) -> bool:
    import base64
    import binascii
    try:
        return isinstance(v, str) and len(base64.b64decode(v, validate=True)) == 32
    except (binascii.Error, ValueError):
        return False


def allowed_actions() -> set[str]:
    """The action types this site allows: RESPONSE_ALLOWED_ACTIONS, else every known type."""
    configured = {t.strip() for t in settings.response_allowed_actions.split(",") if t.strip()}
    return ((configured & KNOWN) | KEY_LIFECYCLE) if configured else set(KNOWN)


USER_NAME = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")          # the shape the agent accepts (agent/account.go)


def _target(action_type: str, p: dict) -> dict:
    """What a one-off containment needs, checked when it is asked for. The agent checks it too, but
    by then two people have approved something that could never work."""
    def need(ok, text):
        if not ok:
            raise HTTPException(400, f"{action_type} needs {text}")

    if action_type == "service_restart":
        need(SERVICE_NAME.match(str(p.get("service") or "")), "params.service: a unit name (letters, digits, @ . _ -)")
    elif action_type == "process_kill":
        pid = str(p.get("pid") if not isinstance(p.get("pid"), bool) else "")
        need(pid.isdigit() and 1 < int(pid) <= 4194304, "params.pid: the number of one process, above 1")
        return {**p, "pid": int(pid)}
    elif action_type == "file_quarantine":
        path = str(p.get("path") or "")
        need(path.startswith("/") and posixpath.normpath(path) == path and path != "/", "params.path: the full path of one file")
    elif action_type == "user_disable":
        need(USER_NAME.match(str(p.get("user") or "")), "params.user: the name of one local account")
    return p


async def _reversal_params(conn, a) -> dict:
    """Validate a reversal against its original action and return the params to sign."""
    try:
        orig_id = int(a.params.get("reverses"))
    except (TypeError, ValueError):
        raise HTTPException(400, f"{a.action_type} needs params.reverses: the id of the action it reverses")
    orig = await db.tx_execute(
        conn, "SELECT id, agent_id, action_type, params, status FROM response_actions WHERE id=%(i)s FOR UPDATE",
        {"i": orig_id})
    if orig is None:
        raise HTTPException(404, f"action #{orig_id} not found")
    if orig["action_type"] != REVERSALS[a.action_type]:
        raise HTTPException(400, f"{a.action_type} reverses {REVERSALS[a.action_type]}, "
                                 f"not {orig['action_type']} (#{orig_id})")
    if orig["agent_id"] != a.agent_id:
        raise HTTPException(400, f"action #{orig_id} ran on {orig['agent_id']}, not {a.agent_id}")
    if orig["status"] != "completed":
        raise HTTPException(409, f"action #{orig_id} is '{orig['status']}': only a completed containment can be reversed")
    open_rev = await db.tx_execute(
        conn, """SELECT id FROM response_actions
                  WHERE action_type=%(t)s AND (params->>'reverses')::bigint = %(i)s
                    AND status NOT IN ('rejected', 'expired', 'failed', 'verify_failed')""",
        {"t": a.action_type, "i": orig_id})
    if open_rev is not None:
        raise HTTPException(409, f"action #{orig_id} already has reversal #{open_rev['id']}")
    params = {"reverses": orig_id}
    key = REVERSAL_TARGET.get(a.action_type)
    if key:
        params[key] = (orig["params"] or {}).get(key)
    return params


async def expire_stale() -> list[int]:
    """Close every pending request older than the expiry, each with an audit record.

    Called lazily (on approve, reject and list) rather than by a timer, so there is no
    background job to fail silently: no pending action can be approved past its expiry.
    """
    hours = settings.action_expiry_hours
    reason = f"expired: pending approval for more than {hours:g} h"
    async with db.transaction() as conn:
        rows = await db.tx_fetch(
            conn,
            """UPDATE response_actions SET status='expired', closed_reason=%(r)s, closed_at=now()
                WHERE status='pending_approval'
                  AND created_at < now() - make_interval(secs => %(s)s)
            RETURNING id""",
            {"r": reason, "s": hours * 3600.0})
        for r in rows:
            await audit.append_tx(conn, r["id"], "expired", "system", {"reason": reason})
    return [r["id"] for r in rows]


async def _signing_refusal(conn, action: dict) -> str | None:
    """Why this action must not be signed now, or None. Runs inside the signing transaction;
    FOR SHARE holds the incident and credential rows until it commits (FR-RSP-07)."""
    if action["action_type"] not in allowed_actions():
        return f"action type '{action['action_type']}' is no longer allowed on this site"
    if action.get("incident_id") is not None:
        inc = await db.tx_execute(
            conn, "SELECT status FROM incidents WHERE id=%(i)s FOR SHARE", {"i": action["incident_id"]})
        if inc is None or inc["status"] not in OPEN_INCIDENT:
            return f"incident #{action['incident_id']} is {inc['status'] if inc else 'gone'}, not open"
    return await credential_refusal(conn, action["agent_id"])


async def credential_refusal(conn, agent_id: str) -> str | None:
    cred = await db.tx_execute(
        conn, "SELECT revoked_at FROM agent_credentials WHERE agent_id=%(a)s FOR SHARE", {"a": agent_id})
    if cred is not None and cred["revoked_at"] is not None:
        return f"the credential of agent '{agent_id}' was revoked"
    if cred is None and not settings.shared_agent_token_allowed:
        return f"agent '{agent_id}' has no credential and the fleet token is not allowed"
    return None


async def issue_signed(conn, agent_id: str, action_type: str, params: dict, by: str, *, origin: str,
                       approval: dict, why: dict) -> int:
    """Record and sign one command in the caller's transaction, without a quorum. After it
    commits, call timed.wake()."""
    if action_type not in WITHOUT_QUORUM:
        raise ValueError(f"{action_type} always needs two people")
    nonce = uuid.uuid4().hex
    row = await db.tx_execute(
        conn, """INSERT INTO response_actions (agent_id, action_type, params, requested_by, approvals, nonce, origin)
                 VALUES (%(ag)s,%(t)s,%(p)s,%(by)s,%(ap)s,%(n)s,%(o)s) RETURNING id""",
        {"ag": agent_id, "t": action_type, "p": json.dumps(params), "by": by, "ap": json.dumps([approval]),
         "n": nonce, "o": origin})
    await audit.append_tx(conn, row["id"], "requested", by,
                          {"agent_id": agent_id, "action_type": action_type, "params": params, "origin": origin, **why})
    signed_payload, sig, pub = signing.sign_command({
        "action_id": row["id"], "agent_id": agent_id, "action_type": action_type, "params": params, "nonce": nonce,
        "issued_at": datetime.now(timezone.utc).isoformat()})
    await db.tx_execute(
        conn, """UPDATE response_actions SET status='approved', approved_at=now(), signed_payload=%(sp)s,
                        signature=%(sig)s, signing_pubkey=%(pub)s WHERE id=%(id)s""",
        {"sp": signed_payload, "sig": sig, "pub": pub, "id": row["id"]})
    await audit.append_tx(conn, row["id"], "signed", "system", {"approvals": [approval], "pubkey": pub, "quorum": False})
    return row["id"]


async def request_two_person(conn, agent_id: str, action_type: str, params: dict, by: str, *,
                             incident_id: int | None = None, origin: str = "person") -> dict:
    """A containment request that waits for two people."""
    row = await db.tx_execute(
        conn, """INSERT INTO response_actions (incident_id, agent_id, action_type, params, requested_by, nonce, origin)
                 VALUES (%(i)s,%(ag)s,%(t)s,%(p)s,%(by)s,%(n)s,%(o)s)
                 RETURNING id, agent_id, action_type, params, status, requested_by, created_at""",
        {"i": incident_id, "ag": agent_id, "t": action_type, "p": json.dumps(params), "by": by,
         "n": uuid.uuid4().hex, "o": origin})
    await audit.append_tx(conn, row["id"], "requested", by,
                          {"agent_id": agent_id, "action_type": action_type, "params": params}
                          | ({"origin": origin} if origin != "person" else {}))
    return row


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
        "SELECT status, requested_by, closed_reason FROM response_actions WHERE id=%(id)s", {"id": action_id})
    if not act:
        raise HTTPException(404, "action not found")
    if act["status"] != "pending_approval":
        why = f" ({act['closed_reason']})" if act.get("closed_reason") else ""
        raise HTTPException(409, f"action is '{act['status']}', not pending_approval{why}")
    if approver == act["requested_by"]:
        raise HTTPException(403, "separation of duties: the requester cannot approve their own action")
    raise HTTPException(409, "this approver already approved")


# ----------------------------------------------------- request / approve ----
@router.post("/incidents/{incident_id}/actions", summary="Request a containment action")
async def request_action(incident_id: int, a: ActionIn,
                         who: Annotated[str, Depends(current_actor)] = "anonymous") -> dict:
    return await create_request(incident_id, a, who)


async def create_request(incident_id: int | None, a: ActionIn, who: str) -> dict:
    if a.action_type not in KNOWN:
        raise HTTPException(400, f"unknown action_type; allowed: {sorted(KNOWN)}")
    if a.action_type not in allowed_actions():
        raise HTTPException(403, f"action type '{a.action_type}' is not allowed on this site; "
                                 f"allowed: {sorted(allowed_actions())}")
    if a.action_type in KEY_LIFECYCLE and not _ed25519_b64(a.params.get("pubkey")):
        raise HTTPException(400, f"{a.action_type} needs params.pubkey: a base64 raw Ed25519 public key")
    given = timed.check_params(a.action_type, a.params) if a.action_type in DEFENSE else _target(a.action_type, a.params)
    requester = who or "analyst"
    # State change and its audit record commit together (review fix D1.6).
    async with db.transaction() as conn:
        params = await _reversal_params(conn, a) if a.action_type in REVERSALS else given
        row = await request_two_person(conn, a.agent_id, a.action_type, params, requester, incident_id=incident_id)
        if a.action_type in REVERSALS:
            # The link in the other direction: the ORIGINAL's history now names its reversal.
            await audit.append_tx(conn, params["reverses"], "reversal_requested", requester,
                                  {"reversal_id": row["id"], "action_type": a.action_type})
    row["note"] = f"pending_approval — needs {settings.two_person_min} distinct approvers (not the requester)"
    # Said now, before two people spend their time on something no agent will pick up.
    row["warning"] = reach.obstacle(a.agent_id, await reach.agents(), a.action_type)
    return row


@router.post("/actions/{action_id}/approve", summary="Approve (two-person rule)")
async def approve(action_id: int, ap: Approval | None = None,
                  who: Annotated[str, Depends(current_actor)] = "anonymous",
                  src: Annotated[str, Depends(current_actor_source)] = "none",
                  role: Annotated[str | None, Depends(current_role)] = None,
                  mfa: Annotated[bool | None, Depends(current_mfa)] = None) -> dict:
    approver, how = _decider(who, src, ap.approver if ap else None)
    # FR-SEC-04: while MFA is enforced, an approval from a session that was not opened with a
    # second factor is refused, whatever the role (a stolen password alone must not approve).
    if how.startswith("authenticated") and settings.mfa_enforced and not mfa:
        raise HTTPException(403, "approving containment needs a session signed in with a second "
                                 "factor: set it up under Your account, then sign in with the code")
    # FR-SEC-05: only an approver may approve (never an administrator), and a newly granted
    # approver role does not count until its cooling-off period has passed. Checked again
    # here, not only in the middleware, because this is the decision that matters.
    if how.startswith("authenticated"):
        why_not = await roles.approver_standing(approver, role, how)
        if why_not:
            raise HTTPException(403, why_not)
    await expire_stale()   # FR-RSP-07: an expired request is refused below with its reason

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
        RETURNING agent_id, action_type, params, nonce, approvals, incident_id""",
            {"ap": approver, "src": how, "id": action_id},
        )
        if row is not None:
            await audit.append_tx(conn, action_id, "approved", approver,
                                  {"approvals": len(row["approvals"] or []), "source": how})
    if row is None:
        # A quorum recorded before signing failed (an action stuck by the old ordering): one
        # of its approvers retrying signs it now, instead of being told "already approved".
        stuck = await db.fetch_one(
            "SELECT agent_id, action_type, params, nonce, approvals, status, incident_id FROM response_actions "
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
        refusal = await _signing_refusal(conn, row)
        if refusal is not None:
            await audit.append_tx(conn, action_id, "signing_refused", "system",
                                  {"reason": refusal, "approvals": len(approvals)})
            won = None
        else:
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
    if refusal is not None:
        raise HTTPException(409, f"quorum reached but not signed: {refusal}")
    timed.wake()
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
                 src: Annotated[str, Depends(current_actor_source)] = "none",
                 role: Annotated[str | None, Depends(current_role)] = None) -> dict:
    by, how = _decider(who, src, ap.approver if ap else None)
    if how.startswith("authenticated") and role not in ("approver", "admin"):
        raise HTTPException(403, "approver or admin role required to reject containment")
    await expire_stale()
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
    await expire_stale()
    clauses, params = [], {}
    if status:
        clauses.append("status=%(s)s"); params["s"] = status
    if agent_id:
        clauses.append("agent_id=%(a)s"); params["a"] = agent_id
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    return await db.fetch(
        f"SELECT id, incident_id, agent_id, action_type, params, status, requested_by, approvals, "
        f"created_at, dispatched_at, completed_at, result, closed_reason, closed_at, origin, ends_at, ended_at, ended_how "
        f"FROM response_actions {where} ORDER BY created_at DESC",
        params,
    )


# --------------------------------------------------- agent command channel ---
# A command the agent never got: it asks again, which it only does when it is done with the last
# batch, and no result came. Sending it again is safe, because the agent runs a nonce once; and it is
# only worth it inside the agent's own freshness window (COMMAND_TTL_SEC, 15 minutes).
_CLAIM = """
UPDATE response_actions SET status='dispatched', dispatched_at=now()
 WHERE agent_id=%(a)s AND (status='approved' OR (status='dispatched' AND completed_at IS NULL
       AND dispatched_at < now() - interval '20 seconds' AND approved_at > now() - interval '10 minutes'))
RETURNING id, signed_payload, signature, signing_pubkey, approved_at
"""


async def claim_commands(agent_id: str) -> list[dict]:
    """Claim-and-read in ONE statement: two overlapping polls cannot both receive a command.
    Inside an explicit transaction because db.fetch() never commits: an UPDATE through it
    would be silently rolled back."""
    async with db.transaction() as conn:
        cmds = await db.tx_fetch(conn, _CLAIM, {"a": agent_id})
        cmds.sort(key=lambda c: c["approved_at"])      # oldest approval first, as before
        for c in cmds:
            c.pop("approved_at", None)
            await audit.append_tx(conn, c["id"], "dispatched", f"agent:{agent_id}", {})
    return cmds


@router.get("/v1/agents/{agent_id}/commands", summary="Agent polls for signed commands")
async def poll_commands(agent_id: str, authorization: Annotated[str | None, Header()] = None,
                        x_agent_time: Annotated[str | None, Header()] = None,
                        wait: Annotated[float, Query(ge=0, le=25)] = 0, request: Request = None,
                        x_agent_cannot: Annotated[str | None, Header()] = None,
                        x_agent_cert_ends: Annotated[str | None, Header()] = None) -> list[dict]:
    """With `wait`, an empty answer is held back for up to that many seconds, so a command
    reaches the host as soon as it is signed and not at the agent's next question."""
    # The caller must BE this agent. With the shared fleet token, any holder could claim
    # another agent's signed commands (the victim never got them) — agent_auth.py.
    await agent_auth.require_agent_as(authorization, agent_id)
    await clock.record(agent_id, x_agent_time)       # NFR-SEC-05: flag a drifting clock
    if x_agent_cannot is not None:                   # what this host could not do if asked (agent/timed.go)
        await db.execute("UPDATE agent_clock SET cannot=%(c)s WHERE agent_id=%(a)s AND cannot IS DISTINCT FROM %(c)s",
                         {"a": agent_id, "c": "".join(ch for ch in x_agent_cannot if ch.isprintable())[:300]})
    if ends := clock.parse_agent_time(x_agent_cert_ends):
        await db.execute("UPDATE agent_clock SET cert_ends=%(c)s WHERE agent_id=%(a)s AND cert_ends IS DISTINCT FROM %(c)s", {"a": agent_id, "c": ends})
    until = time.monotonic() + wait
    while True:
        cmds = await claim_commands(agent_id)
        left = until - time.monotonic()
        if cmds or left <= 0:
            return cmds
        await timed.wait_for_command(min(1.0, left))   # another API replica may have signed it
        if request is not None and await request.is_disconnected():
            return []                                  # nobody is listening: claim nothing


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
            {"s": status, "res": json.dumps({"status": r.status, "output": r.output}),
             "id": action_id, "ag": owner},
        )
        if done is not None:
            await timed.after_result(conn, action_id, status)
            await audit.append_tx(conn, action_id, status,
                                  f"agent:{done['agent_id']}" if owner else "agent:shared-token",
                                  {"output": (r.output or "")[:500], "auth": ident.source})
    if done is None:
        raise HTTPException(409, "no dispatched action with that id for this agent (unknown, "
                                 "not yet dispatched, already reported, or another agent's)")
    return {"id": action_id, "status": status}


@router.get("/response/audit/verify", summary="Verify the action audit hash-chain (and its external anchors)")
async def verify_audit() -> dict:
    rows = audit.read_rows()
    out = audit.verify_rows(rows)
    anchors_, problems = anchors.load_anchors()
    out["anchor"] = anchors.check("action_audit", rows, anchors_, problems)
    if not out["anchor"]["ok"]:
        out["ok"] = False
        out.setdefault("reason", out["anchor"]["reason"])
    return out


@router.get("/fleet/clock", summary="Each agent's clock skew against the server, flagged beyond the limit")
async def fleet_clock() -> dict:
    return await clock.fleet()


@router.get("/audit/checkpoint", summary="Current heads of both audit chains, for the auditor to sign")
async def audit_checkpoint() -> dict:
    return anchors.checkpoint_from_heads(anchors.read_heads())
