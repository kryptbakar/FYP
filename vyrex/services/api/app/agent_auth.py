"""Per-agent credentials for the agent command and hunt channel (review fix D1.3 / D1.5).

Before this, every agent presented ONE fleet-wide token (INGEST_AGENT_TOKEN), and the API
checked only that the caller held it, never WHICH agent it was. So the token from any one
host (it sits in that host's environment) let the holder:

* poll ``/v1/agents/<any-id>/commands``, which claims another agent's signed containment
  commands. The victim agent never receives them: containment silently suppressed;
* report those actions ``completed`` (``POST /v1/commands/<id>/result``), so the console
  shows containment done when nothing ran;
* submit hunt results under any agent's name, with any ``asset_id``.

Now each agent has its own random credential, stored only as a SHA-256 digest (the token
is 256 bits of randomness, so a fast hash is the right choice here, unlike passwords), and
every channel call is bound to the agent that credential belongs to.

The shared fleet token still works, so existing deployments keep running, but only:
* for agents that have NO credential (enrolling an agent removes the fleet token's power
  to act for it; revoking keeps it removed), and
* outside production, unless ``AGENT_SHARED_TOKEN_ALLOWED`` says otherwise. Production
  refuses it on this channel by default.

Enrol from the API container (works with auth on or off):
    python -m app.agent_auth enroll agent-001 [host] # prints the token ONCE; host binds hunt results
    python -m app.agent_auth revoke agent-001
    python -m app.agent_auth list
or, with auth enabled, as an admin: ``POST /agents/{agent_id}/credentials``.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import sys
from dataclasses import dataclass

from fastapi import HTTPException

from . import db
from .config import settings

SHARED = "shared-token"
CREDENTIAL = "credential"


@dataclass(frozen=True)
class AgentIdentity:
    agent_id: str | None   # None: the legacy fleet token, which cannot tell agents apart
    source: str            # credential | shared-token


def digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_token() -> str:
    return "vxa_" + secrets.token_urlsafe(32)


def _bearer(authorization: str | None) -> str:
    """Exactly `Bearer <token>`, as before: no case folding, no trimming."""
    a = authorization or ""
    return a[7:] if a.startswith("Bearer ") else ""


async def authenticate(authorization: str | None) -> AgentIdentity:
    """Who is calling. Fails CLOSED: no token, unknown token or a revoked one is 401."""
    token = _bearer(authorization)
    if not token:
        raise HTTPException(status_code=401, detail="agent credential required")
    shared = settings.ingest_agent_token
    if shared and hmac.compare_digest(token.encode(), shared.encode()):
        if not settings.shared_agent_token_allowed:
            raise HTTPException(status_code=401,
                                detail="the shared fleet token is not accepted here; enrol this agent")
        return AgentIdentity(None, SHARED)
    row = await db.fetch_one(
        "SELECT agent_id, revoked_at FROM agent_credentials WHERE token_sha256 = %(d)s",
        {"d": digest(token)})
    if row:
        if row["revoked_at"] is not None:
            raise HTTPException(status_code=401, detail="agent credential revoked")
        return AgentIdentity(row["agent_id"], CREDENTIAL)
    raise HTTPException(status_code=401, detail="invalid agent credential")


async def is_enrolled(agent_id: str) -> bool:
    """Has a credential, current OR revoked: revocation must not hand control back to the
    fleet token."""
    row = await db.fetch_one("SELECT 1 AS x FROM agent_credentials WHERE agent_id = %(a)s",
                             {"a": agent_id})
    return row is not None


async def require_agent_as(authorization: str | None, agent_id: str) -> AgentIdentity:
    """The caller must BE ``agent_id``: its own credential, or the fleet token for an agent
    that was never enrolled."""
    ident = await authenticate(authorization)
    if ident.source == CREDENTIAL:
        if ident.agent_id != agent_id:
            raise HTTPException(status_code=403, detail="this credential belongs to another agent")
    elif await is_enrolled(agent_id):
        raise HTTPException(status_code=403,
                            detail="agent is enrolled; the shared fleet token cannot act for it")
    return ident


async def bound_host(agent_id: str, claimed: str | None) -> str:
    """The one host an enrolled agent may file hunt results for.

    The asset id in a result used to be whatever the request body said, so an enrolled but
    compromised agent could file fabricated rows as another host's evidence (agent-007
    posting a process list "for" dc-01). The credential is now bound to a host: at
    enrolment (``enroll <agent> <host>``) or, failing that, to the first host it reports
    (trust on first use, atomically). A later claim of any other host is refused."""
    claimed = (claimed or "").strip() or None
    for _ in range(2):                         # a second pass only if a concurrent bind won
        cur = await db.fetch_one("SELECT host_id FROM agent_credentials WHERE agent_id = %(a)s",
                                 {"a": agent_id})
        if cur is None:
            raise HTTPException(status_code=403, detail="agent is not enrolled")
        if cur["host_id"]:
            if claimed is None or claimed == cur["host_id"]:
                return cur["host_id"]          # no claim means "my bound host"
            raise HTTPException(status_code=403,
                                detail=f"this agent's credential is bound to host {cur['host_id']!r}, "
                                       f"not {claimed!r}")
        row = await db.execute(
            "UPDATE agent_credentials SET host_id = %(h)s WHERE agent_id = %(a)s AND host_id IS NULL "
            "RETURNING host_id", {"h": claimed or agent_id, "a": agent_id})
        if row:
            return row["host_id"]
    raise HTTPException(status_code=409, detail="host binding changed concurrently; retry")


# --------------------------------------------------------------- enrolment ---
async def issue(agent_id: str, created_by: str, host_id: str | None = None) -> str:
    """Create or ROTATE an agent's credential; returns the token (shown once, never stored).
    `host_id` binds the credential to the host it collects for; rotating keeps an existing
    binding unless a new host is given."""
    if not agent_id or len(agent_id) > 128:
        raise ValueError("agent_id must be 1-128 characters")
    token = new_token()
    await db.execute(
        """INSERT INTO agent_credentials (agent_id, token_sha256, created_by, host_id)
           VALUES (%(a)s, %(d)s, %(by)s, %(h)s)
           ON CONFLICT (agent_id) DO UPDATE SET token_sha256 = EXCLUDED.token_sha256,
               created_by = EXCLUDED.created_by, created_at = now(), revoked_at = NULL,
               host_id = COALESCE(EXCLUDED.host_id, agent_credentials.host_id)
           RETURNING agent_id""",
        {"a": agent_id, "d": digest(token), "by": created_by, "h": host_id})
    return token


async def revoke(agent_id: str) -> bool:
    row = await db.execute(
        "UPDATE agent_credentials SET revoked_at = now() WHERE agent_id = %(a)s "
        "AND revoked_at IS NULL RETURNING agent_id", {"a": agent_id})
    return row is not None


async def listing() -> list[dict]:
    return await db.fetch(
        "SELECT agent_id, created_by, created_at, revoked_at FROM agent_credentials ORDER BY agent_id")


def _cli(argv: list[str]) -> int:
    import asyncio

    from . import schema

    if (len(argv) < 1 or argv[0] not in ("enroll", "revoke", "list")
            or (argv[0] == "enroll" and len(argv) not in (2, 3)) or (argv[0] == "revoke" and len(argv) != 2)):
        print(__doc__.split("Enrol from")[1].split("or, with auth")[0].strip(), file=sys.stderr)
        return 2
    schema.ensure_schema()
    if argv[0] == "enroll":
        token = asyncio.run(issue(argv[1], "cli", argv[2] if len(argv) == 3 else None))
        print(token)
        print(f"enrolled {argv[1]}: give this token to that agent as AGENT_API_TOKEN. "
              "It is not stored and cannot be shown again.", file=sys.stderr)
    elif argv[0] == "revoke":
        print("revoked" if asyncio.run(revoke(argv[1])) else "no active credential", file=sys.stderr)
    else:
        for r in asyncio.run(listing()):
            print(f"{r['agent_id']}\tcreated {r['created_at']:%Y-%m-%d %H:%M} by {r['created_by']}"
                  f"\t{'REVOKED ' + str(r['revoked_at']) if r['revoked_at'] else 'active'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli(sys.argv[1:]))
