"""Agent clock skew (NFR-SEC-05).

Every agent poll (commands and hunts) carries the agent's own clock in ``X-Agent-Time``.
The server records ``agent time - server time`` per agent and flags any agent whose clock is
more than ``CLOCK_SKEW_FLAG_S`` (60 s) off. This matters beyond tidy timestamps: a signed
command carries its issue time and the agent refuses it outside the freshness window, so a
drifting clock silently blocks containment on exactly the host that needs it. Audit and
incident times also become unreliable.

The measurement includes the request's network time (well under a second on a site LAN),
which is negligible against the 60 s threshold. Hosts should follow the site's internal NTP
server (to within 5 s); this check is the alarm for when one does not.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone

from . import db
from .config import settings

log = logging.getLogger("api.clock")


def parse_agent_time(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        t = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


async def record(agent_id: str, raw: str | None, now: datetime | None = None) -> float | None:
    """Record this poll's skew in seconds (agent minus server); None if no usable header."""
    t = parse_agent_time(raw)
    if t is None:
        return None
    skew = (t - (now or datetime.now(timezone.utc))).total_seconds()
    flagged = abs(skew) > settings.clock_skew_flag_s
    prev = await db.fetch_one("SELECT flagged FROM agent_clock WHERE agent_id=%(a)s", {"a": agent_id})
    await db.execute(
        """INSERT INTO agent_clock (agent_id, skew_s, flagged, seen_at) VALUES (%(a)s, %(s)s, %(f)s, now())
           ON CONFLICT (agent_id) DO UPDATE SET skew_s = EXCLUDED.skew_s, flagged = EXCLUDED.flagged,
                                                seen_at = now()""",
        {"a": agent_id, "s": skew, "f": flagged})
    if flagged and not (prev and prev["flagged"]):
        log.warning("clock skew: agent %s is %+.0f s from the server (limit %s s); signed commands "
                    "may be refused until its NTP is fixed", agent_id, skew, settings.clock_skew_flag_s)
    return skew


async def fleet() -> dict:
    rows = await db.fetch("SELECT agent_id, skew_s, flagged, seen_at FROM agent_clock ORDER BY abs(skew_s) DESC")
    return {"limit_s": settings.clock_skew_flag_s,
            "flagged": [r["agent_id"] for r in rows if r["flagged"]],
            "agents": rows}
