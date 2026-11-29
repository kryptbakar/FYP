"""Access audit — records *who viewed or changed what*.

Distinct from the response-action hash-chain (which covers destructive actions): this is
the access log a regulated buyer asks for. To avoid flooding, only state-changing requests
(POST/PATCH/PUT/DELETE) and explicit identity checks (/whoami) are recorded. The DB write
runs in a worker thread so it never blocks the event loop, and failures are swallowed so the
audit can never take the API down.
"""
from __future__ import annotations

import asyncio
import logging

import psycopg

from .config import settings
from .auth_guard import proxy_trusted, role_from_groups

log = logging.getLogger("api.access")

_AUDITED_METHODS = {"POST", "PATCH", "PUT", "DELETE"}


def _who(request) -> tuple[str, str | None]:
    """The identity to record, and its role. Review fix D1.4.

    This used to read X-Auth-Request-User straight off the request, so any caller could
    write any name into the access log — and map it to a role with the same substring test
    that made "not-an-admin" an admin. Now: the principal the auth middleware PROVED wins;
    proxy headers count only from the trusted proxy; anything else is recorded as an
    unverified claim, never as a fact.
    """
    principal = getattr(getattr(request, "state", None), "principal", None)
    if principal is not None:
        return principal.user, principal.role
    if proxy_trusted(request.headers):
        user = request.headers.get("x-auth-request-user") or request.headers.get("x-forwarded-user")
        if user:
            return user, role_from_groups(request.headers.get("x-auth-request-groups", ""))
    claimed = request.headers.get("x-analyst")
    return (f"unverified:{claimed}" if claimed else "anonymous"), None


def _write(actor, role, tenant, method, path, status) -> None:
    try:
        with psycopg.connect(settings.postgres_dsn, autocommit=True, connect_timeout=2) as conn:
            conn.execute(
                "INSERT INTO access_audit (actor, role, tenant, method, path, status) "
                "VALUES (%s,%s,%s,%s,%s,%s)",
                (actor, role, tenant, method, path, status),
            )
    except Exception as e:  # never let auditing break a request
        log.debug("access audit skipped: %s", e)


async def access_audit_middleware(request, call_next):
    response = await call_next(request)
    path = request.url.path
    if request.method in _AUDITED_METHODS or path.endswith("/whoami"):
        actor, role = _who(request)
        tenant = request.headers.get("x-tenant", "default")
        try:
            await asyncio.to_thread(_write, actor, role, tenant, request.method, path, response.status_code)
        except Exception as e:
            log.debug("access audit dispatch skipped: %s", e)
    return response
