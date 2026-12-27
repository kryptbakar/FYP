"""Can this agent be reached, and could it carry this out? Asked before two people spend time
approving something, and for a hunt that would otherwise say "queued" for ever.
"""
from __future__ import annotations

from datetime import datetime, timezone

from . import db
from .config import settings

SILENT_S = 120        # an agent asks for work at least every 15 seconds


def _pairs(said: str | None) -> dict[str, str]:
    """X-Agent-Cannot: 'ip_block=nft is not installed;hunt_osquery=osquery is not installed'."""
    return {k: why or "it did not say why" for k, _, why in (x.partition("=") for x in (said or "").split(";")) if k}


async def agents() -> dict[str, dict]:
    """Every agent the server knows: enrolled, or seen asking for work."""
    rows = await db.fetch("""
        SELECT COALESCE(k.agent_id, c.agent_id) AS agent_id, k.host_id, k.agent_id IS NOT NULL AS enrolled, k.revoked_at IS NOT NULL AS revoked,
               c.seen_at, c.cannot FROM agent_credentials k FULL JOIN agent_clock c ON c.agent_id = k.agent_id ORDER BY 1""")
    return {r["agent_id"]: r for r in rows}


def obstacle(agent_id: str, known: dict[str, dict], needs: str | None = None) -> str | None:
    """Why this agent will not do it now, in words, or None."""
    a = known.get(agent_id)
    if a is None:
        names = ", ".join(list(known)[:5]) or "none"
        return f"no agent called '{agent_id}' has ever checked in (agents: {names})"
    if a["revoked"]:
        return f"the credential of agent '{agent_id}' was revoked"
    if not a["enrolled"] and not settings.shared_agent_token_allowed:
        return f"agent '{agent_id}' is not enrolled, so the server refuses it (python -m app.agent_auth enroll {agent_id} <host>)"
    if a["seen_at"] is None:
        return f"agent '{agent_id}' is enrolled but has never checked in"
    quiet = (datetime.now(timezone.utc) - a["seen_at"]).total_seconds()
    if quiet > SILENT_S:
        ago = f"{quiet / 60:.0f} minutes" if quiet < 7200 else f"{quiet / 3600:.0f} hours" if quiet < 172800 else f"{quiet / 86400:.0f} days"
        return f"agent '{agent_id}' was last heard from {ago} ago"
    if needs and (why := _pairs(a["cannot"]).get(needs)):
        return f"agent '{agent_id}' cannot do this: {why}"
    return None


async def agent_for(finding: dict) -> str | None:
    """The agent that can act on the host a finding is about, or None when the host has none.

    A finding names a host. A command names an agent, and the two names differ. Sending a command
    to the host's name put it in a queue no agent reads."""
    ev = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    host = finding.get("asset_id")
    row = await db.fetch_one("""
        SELECT agent_id FROM (
            SELECT agent_id, 1 AS o FROM agent_credentials WHERE host_id = %(h)s AND revoked_at IS NULL
            UNION ALL SELECT agent_id, 2 FROM agent_credentials WHERE agent_id = ANY(%(n)s) AND revoked_at IS NULL AND host_id IS NULL
            UNION ALL SELECT agent_id, 3 FROM agent_clock c WHERE agent_id = ANY(%(n)s)
                         AND NOT EXISTS (SELECT 1 FROM agent_credentials k WHERE k.agent_id = c.agent_id)) x ORDER BY o LIMIT 1""",
        {"h": host, "n": [x for x in (ev.get("agent_id"), host) if x]})
    return row["agent_id"] if row else None
