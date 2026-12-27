"""Roles, and the separation of approval from administration (FR-SEC-05).

Before this, `admin` could do everything, including approving containment and (from the
database or a future user API) handing roles out. One administrator could therefore make
a second account an approver and satisfy the two-person rule alone. Now:

* **approver** may approve (and reject) containment, and otherwise has analyst rights. It
  may not manage users.
* **admin** manages users and roles, and may reject containment, but may NOT approve it.
* Every role change is a request that ``two_person_min`` administrators approve, none of
  them the requester or the person whose role changes (routers/users.py).
* A newly granted approver role does not count towards a quorum for
  ``approver_cooling_off_h`` (default 24 h), so a grant cannot be used the moment it lands.
  For identity-provider principals (no users row) the clock starts the first time VYREX
  sees them holding the role.

These rules bind authenticated identities. With auth off (development) there is no
identity to bind, and the two-person rule is recorded as advisory, as before.

Bootstrap: a fresh production install has one administrator, so no grant could ever reach
two approvals. While the site has fewer than ``two_person_min + 1`` administrators, an
operator with a shell in the API container may set roles directly; each use is written to
the audit chain:

    python -m app.roles bootstrap <username> <role>      # only while bootstrapping
    python -m app.roles list
"""
from __future__ import annotations

import asyncio
import sys
from datetime import datetime, timedelta, timezone

from . import audit, db
from .config import settings

ROLES = ("viewer", "analyst", "approver", "admin")
WRITERS = frozenset({"analyst", "approver", "admin"})


def cooling_off() -> timedelta:
    return timedelta(hours=settings.approver_cooling_off_h)


async def approver_standing(user: str, role: str | None, source: str) -> str | None:
    """Why this authenticated principal may NOT approve containment now, or None.

    `source` is the actor source, e.g. "authenticated:session" or "authenticated:header".
    """
    if role != "approver":
        return ("the approver role is required to approve containment"
                + ("; administrators may not approve (separation of duties)" if role == "admin" else ""))
    if source.endswith(":header"):
        row = await db.execute(
            """INSERT INTO idp_role_seen (username, role) VALUES (%(u)s, 'approver')
               ON CONFLICT (username, role) DO UPDATE SET role = EXCLUDED.role
               RETURNING first_seen AS since""", {"u": user})
    else:
        row = await db.fetch_one(
            "SELECT role_granted_at AS since FROM users WHERE username=%(u)s AND role='approver' AND disabled_at IS NULL", {"u": user})
        if row is None:
            return "no approver role is recorded for this user"
    since = row["since"] if row else None
    if since is None:          # granted before this control existed
        return None
    ready = since + cooling_off()
    if datetime.now(timezone.utc) < ready:
        return (f"the approver role was granted at {since.isoformat(timespec='minutes')} and counts "
                f"towards a quorum only after {settings.approver_cooling_off_h:g} h "
                f"({ready.isoformat(timespec='minutes')})")
    return None


def counts_from(since: datetime | None) -> datetime | None:
    """When a granted approver role starts to count, or None when it does already."""
    ready = since + cooling_off() if since else None
    return ready if ready and datetime.now(timezone.utc) < ready else None


async def admin_count() -> int:
    row = await db.fetch_one("SELECT count(*) AS n FROM users WHERE role='admin' AND disabled_at IS NULL")
    return int(row["n"]) if row else 0


async def bootstrap_set(username: str, role: str, operator: str = "bootstrap-cli") -> str:
    if role not in ROLES:
        raise ValueError(f"unknown role {role!r}; one of {ROLES}")
    have = await admin_count()
    if have >= settings.two_person_min + 1:
        raise PermissionError(f"the site has {have} administrators: use a role request "
                              "(People, in the console), not the bootstrap command")
    async with db.transaction() as conn:
        row = await db.tx_execute(
            conn, "UPDATE users SET role=%(r)s, role_granted_at=now() WHERE username=%(u)s RETURNING username",
            {"r": role, "u": username})
        if row is None:
            raise LookupError(f"no user {username!r}")
        await audit.append_tx(conn, None, "role_bootstrap", operator,
                              {"username": username, "role": role, "admins_before": have})
    return f"{username} is now {role} (bootstrap; {have} administrator(s) before)"


def _cli(argv: list[str]) -> int:
    if argv[:1] == ["bootstrap"] and len(argv) == 3:
        try:
            print(asyncio.run(bootstrap_set(argv[1], argv[2])))
            return 0
        except (ValueError, PermissionError, LookupError) as e:
            print(f"refused: {e}", file=sys.stderr)
            return 1
    if argv[:1] == ["list"]:
        for r in asyncio.run(db.fetch("SELECT username, role, role_granted_at FROM users ORDER BY username")):
            print(f"{r['username']}\t{r['role']}\t{r['role_granted_at'] or '-'}")
        return 0
    print(__doc__.split("Bootstrap:")[1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
