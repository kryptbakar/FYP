"""Current-user identity, surfaced from the oauth2-proxy / Keycloak forward-auth.

In the production topology (Phase 8) oauth2-proxy authenticates every request and injects
the user and their realm roles as X-Auth-Request-* headers. This endpoint reflects them so
the console can show *who is signed in and with what role* — i.e. make SSO/RBAC visible in
the product, not just in the K3s manifests. With no proxy in front (dev/demo) it returns an
unauthenticated marker and the console shows a demo identity.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query, Request

from .. import db
from ..auth_guard import proxy_trusted, resolve_principal, role_from_groups

router = APIRouter(tags=["identity"])


@router.get("/whoami", summary="Current authenticated user & roles (from SSO forward-auth)")
async def whoami(request: Request) -> dict:
    # Same rules as the auth guard: identity headers count only from the trusted proxy, and
    # roles come from EXACT group names. This used to believe the headers from any caller
    # and match groups by substring ("not-an-admin" displayed as admin).
    if not proxy_trusted(request.headers):
        # Signed in on VYREX's own page. This used to answer "not authenticated" to every such person.
        p = getattr(getattr(request, "state", None), "principal", None) or await resolve_principal(request)
        return {"authenticated": p is not None, "user": p.user if p else None, "email": None, "roles": [p.role] if p else [],
                "role": p.role if p else None, "mfa": p.mfa if p else None,
                "sso": "VYREX's own sign-in" if p else "none: nobody is signed in"}
    hdr = request.headers
    user = hdr.get("x-auth-request-user") or hdr.get("x-forwarded-user")
    raw = hdr.get("x-auth-request-groups") or ""
    role = role_from_groups(raw) if user else None
    return {
        "authenticated": bool(user and role),
        "user": user,
        "email": hdr.get("x-auth-request-email"),
        "roles": [g.strip() for g in raw.split(",") if g.strip()],
        "role": role,
        "sso": "keycloak / oauth2-proxy",
    }


@router.get("/tenants", summary="List organizations (multi-tenancy foundation)")
async def tenants() -> list[dict]:
    rows = await db.fetch("SELECT id, name, created_at FROM tenants ORDER BY created_at")
    return rows or [{"id": "default", "name": "Default organization"}]


@router.get("/access/audit", summary="Access audit log — who viewed/changed what")
async def access_audit_log(limit: Annotated[int, Query(ge=1, le=200)] = 50) -> list[dict]:
    return await db.fetch(
        "SELECT seq, actor, role, tenant, method, path, status, created_at "
        "FROM access_audit ORDER BY seq DESC LIMIT %(l)s",
        {"l": limit},
    )
