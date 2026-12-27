"""Authentication + RBAC enforcement — the gate the threat model (TB2) requires.

VYREX already has identities (local login in routers/auth.py, or oauth2-proxy/Keycloak
headers in K3s) but, until now, nothing *enforced* them: any caller could reach any
route. This middleware closes that gap.

Design goals:
  - **Fail safe, not surprising.** Off by default (`settings.auth_required` is False in
    dev) so the local demo is unchanged; ALWAYS on in production (soc_env=production).
  - **Two identity sources, one principal.** Accept either the oauth2-proxy headers
    (x-auth-request-user / -groups) used in K3s, or a local session bearer token
    (sessions table). Whichever is present wins.
  - **Least privilege by role.** viewer = read-only; analyst = read + write, and sees what
    autonomous defense did without being able to change it;
    automation = n8n: reads, and the few writes in AUTOMATION_WRITES, never an approval;
    approver = analyst + approving/rejecting containment; admin = users and roles,
    defense, agents and the AI-analyst trigger, but NOT approving containment
    (separation of duties, FR-SEC-05; see roles.py).
  - **The current role, every request.** A session's role is read from `users` on each
    request, not from the snapshot taken at login, so revoking a role takes effect at
    once (FR-SEC-06 b).
  - **Agent routes use the agent token,** not a human session (the endpoint agent
    posts command results over mTLS + bearer). They are gated separately.

The decision logic (`authorize`, path classifiers) is pure and unit-tested without a
DB; the middleware only adds principal resolution (header or session lookup).
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import re
from dataclasses import dataclass
from typing import Annotated

from fastapi import Header, Request
from fastapi.responses import JSONResponse

from . import db
from .config import settings

log = logging.getLogger("api.authz")

WRITE_METHODS = {"POST", "PATCH", "PUT", "DELETE"}

# Always reachable without a principal: probes, service banner, metrics, the API docs,
# and the login/logout/me endpoints themselves (you must be able to log in).
PUBLIC_EXACT = {"/", "/health", "/health/ready", "/version", "/metrics",
                "/openapi.json", "/auth/login", "/auth/me", "/auth/hint", "/auth/logout",
                # Authenticated by the OLD password in the body (and throttled), so that a
                # production admin on a first-boot or demo password can rotate it.
                "/auth/password",
                # FR-SEC-04: enrolment is authenticated by the password in the body (and
                # throttled), because a privileged user cannot sign in until they have enrolled.
                "/auth/mfa/enroll", "/auth/mfa/confirm", "/auth/mfa/off"}

# Header the trusted proxy injects; identity headers are ignored without it (D1.4).
PROXY_SECRET_HEADER = "x-vyrex-proxy-auth"
PUBLIC_PREFIXES = ("/docs", "/redoc")

# Endpoint-agent routes — authenticated by a per-agent credential (or, where still
# allowed, the legacy fleet token), not a human session. See agent_auth.py.
AGENT_PREFIXES = ("/v1/",)

# Routes that require the admin role: user and role management, autonomous defense,
# agent credentials, and triggering the AI analyst. Containment is handled separately:
# requesting it is analyst-level, approving it needs the approver role (which an admin
# does not have), rejecting it needs approver or admin, listing it any signed-in user.
ADMIN_PREFIXES = ("/defense", "/agent/triage", "/agents", "/users", "/role-requests")
APPROVE_PATH = re.compile(r"^/actions/\d+/approve/?$")
REJECT_PATH = re.compile(r"^/actions/\d+/reject/?$")
# Autonomous defense is managed by administrators, but an approver must be able to see it, be the
# second person for a higher level, end one action early, and pull the emergency stop.
DEFENSE_APPROVER = re.compile(r"^/defense/(policy/requests/\d+/confirm|actions/\d+/undo|stop)/?$")
WRITER_ROLES = ("admin", "approver", "analyst")
# What the automation engine (n8n) may write, and nothing else. It may ASK two people to contain a
# host (/incidents/N/actions). Approving, rejecting, the defense level, users and agents are not here,
# so a changed or stolen workflow cannot do them: the server refuses, not the workflow.
AUTOMATION_WRITES = re.compile(r"^/(incidents(/correlate|/\d+/(tasks|actions|observables/auto))?|alerts/dispatch|hunts|investigations(/triage)?"
                               r"|notifications(/refresh)?|posture/snapshot|reports|playbooks/[\w-]+/run|ask|receipts/verify)/?$")
# POST only because the input does not belong in a URL (too large, or logged by proxies).
# Nothing is written, so a viewer may call them.
READING_POSTS = {"/receipts/verify", "/ask", "/toolkit/email", "/toolkit/log"}


@dataclass
class Principal:
    user: str
    role: str          # admin | approver | analyst | viewer
    source: str        # header | session
    mfa: bool = False  # signed in with a second factor (FR-SEC-04)


def _group_set(raw: str) -> set[str]:
    """oauth2-proxy sends groups comma-separated; Keycloak full-path groups lead with '/'."""
    return {g.strip().lstrip("/").lower() for g in (raw or "").split(",") if g.strip()}


def role_from_groups(groups: str) -> str | None:
    """Map group membership to a role by EXACT name (most-privileged wins).

    Review fix D1.4. This was `"admin" in groups` — a substring test over the raw header,
    so "not-an-admin", "sysadmin-readonly" or "admin-requests" all granted admin, and ANY
    non-empty group string granted viewer. Now only configured group names count, and
    membership of unrelated groups grants nothing.
    """
    have = _group_set(groups)
    if have & _group_set(settings.admin_groups_raw):
        return "admin"     # an admin who is also in an approver group still may not approve
    if have & _group_set(settings.approver_groups_raw):
        return "approver"
    if have & _group_set(settings.analyst_groups_raw):
        return "analyst"
    if have & _group_set(settings.viewer_groups_raw):
        return "viewer"
    return None


def proxy_trusted(headers) -> bool:
    """Did this request come through the trusted identity proxy?

    Review fix D1.4. Identity headers used to be honoured from ANY caller, so anyone who
    could reach the API port (published on all interfaces in compose) could send
    `X-Auth-Request-User: x` + `X-Auth-Request-Groups: soc-admin` and be admin — even
    with auth enforced. Now they count only alongside the shared secret the proxy injects
    (constant-time compare). No secret configured means they never count.
    """
    secret = settings.proxy_shared_secret
    if not secret:
        return False
    return hmac.compare_digest((headers.get(PROXY_SECRET_HEADER) or "").encode(), secret.encode())


def is_public(path: str) -> bool:
    return path in PUBLIC_EXACT or path.startswith(PUBLIC_PREFIXES)


def is_agent_path(path: str) -> bool:
    return path.startswith(AGENT_PREFIXES)


def requires_admin(path: str) -> bool:
    return path.startswith(ADMIN_PREFIXES)


def authorize(principal: Principal | None, method: str, path: str) -> tuple[bool, int, str]:
    """Pure authorization decision. Returns (allowed, http_status, reason).

    Assumes public and agent paths are handled by the caller (they never reach here)."""
    if principal is None:
        return False, 401, "authentication required"
    if principal.role == "automation":
        if method == "POST" and AUTOMATION_WRITES.match(path):
            return True, 200, "ok"
        if method in WRITE_METHODS:
            return False, 403, "the automation engine may not do this; a person has to"
        if requires_admin(path) and not path.startswith("/defense/"):
            return False, 403, "admin role required for user, role, agent and defense management"
        return True, 200, "ok"
    if method in WRITE_METHODS and APPROVE_PATH.match(path):
        if principal.role != "approver":
            return False, 403, ("approver role required to approve containment"
                                + ("; administrators may not approve" if principal.role == "admin" else ""))
        return True, 200, "ok"
    if method in WRITE_METHODS and REJECT_PATH.match(path):
        if principal.role not in ("approver", "admin"):
            return False, 403, "approver or admin role required to reject containment"
        return True, 200, "ok"
    if method in WRITE_METHODS and path.startswith("/actions"):
        return False, 403, "containment is requested on an incident and decided by approvers"
    if (principal.role == "approver" and (path == "/defense" or path.startswith("/defense/"))
            and (method not in WRITE_METHODS or DEFENSE_APPROVER.match(path))):
        return True, 200, "ok"
    # An analyst on shift has to know what VYREX blocked and why. Not where the decoys are: the fewer
    # people know, the more a touched one means.
    if (principal.role == "analyst" and method not in WRITE_METHODS and path.startswith("/defense/")
            and not path.startswith("/defense/decoys")):
        return True, 200, "ok"
    if requires_admin(path) and principal.role != "admin":
        return False, 403, "admin role required for user, role, agent and defense management"
    if method in WRITE_METHODS and path not in READING_POSTS and principal.role not in WRITER_ROLES:
        return False, 403, "viewer role is read-only"
    return True, 200, "ok"


def session_key(token: str) -> str:
    """What the sessions table stores for a bearer token: its SHA-256 (FR-SEC-06 a).

    The token is 256 random bits, so a fast hash is the right tool (as for agent
    credentials). A copy of the table, or a backup of it, then holds nothing a caller can
    present: the digest is not a valid bearer token.
    """
    return hashlib.sha256(token.encode()).hexdigest()


def _bearer(request) -> str:
    return (request.headers.get("authorization") or "").removeprefix("Bearer ").strip()


async def _valid_agent_credential(request) -> bool:
    """A per-agent credential, or the fleet token where it is still allowed (agent_auth.py).
    Which agent may do what is decided in the handlers, which know the agent and action."""
    from . import agent_auth
    try:
        await agent_auth.authenticate(request.headers.get("authorization"))
        return True
    except Exception:  # noqa: BLE001  (HTTPException: not a valid agent caller)
        return False


async def resolve_principal(request) -> Principal | None:
    """Header identity (oauth2-proxy / Keycloak) first, then a local session token.

    Header identity counts only from the trusted proxy (see `proxy_trusted`), and a
    session only until it expires (sessions used to live forever; rows from before the
    `expires_at` column have NULL and are treated as expired).
    """
    if proxy_trusted(request.headers):
        user = request.headers.get("x-auth-request-user") or request.headers.get("x-forwarded-user")
        role = role_from_groups(request.headers.get("x-auth-request-groups", ""))
        if user and role:
            # The identity provider performs the second factor for header identities.
            return Principal(user=user, role=role, source="header", mfa=settings.idp_enforces_mfa)
    token = _bearer(request)
    if token and settings.automation_token and hmac.compare_digest(token.encode(), settings.automation_token.encode()):
        return Principal(user="n8n", role="automation", source="service")
    if token:
        # The user's CURRENT role, not the one copied into the session at login.
        s = await db.fetch_one(
            "SELECT s.username, u.role, coalesce(s.mfa, false) AS mfa FROM sessions s "
            "JOIN users u ON u.username = s.username "
            "WHERE s.token=%(t)s AND s.expires_at > now() AND u.disabled_at IS NULL",
            {"t": session_key(token)})
        if s:
            return Principal(user=s["username"], role=s["role"], source="session", mfa=bool(s["mfa"]))
    return None


def _deny(status: int, reason: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": reason})


async def auth_guard_middleware(request, call_next):
    if not settings.auth_required:
        # Nobody is refused, but a person who did sign in is recorded by name. Everything used to be
        # written down as "anonymous", so one signed-in person could also never approve another's request.
        if request.method in WRITE_METHODS and _bearer(request):
            try:
                p = await resolve_principal(request)
            except Exception:  # noqa: BLE001  (the write itself will report a database that is down)
                p = None
            request.state.signed_in = p.user if p else None
        return await call_next(request)

    path = request.url.path
    if is_public(path):
        return await call_next(request)
    if is_agent_path(path):
        if await _valid_agent_credential(request):
            return await call_next(request)
        return _deny(401, "valid agent credential required")

    principal = await resolve_principal(request)
    # Stash it so handlers can attribute writes to the AUTHENTICATED identity. Without
    # this the middleware proved who the caller was and then threw that away, leaving
    # routes to trust a client-supplied `x-analyst` header — so an authenticated viewer
    # could write `x-analyst: admin` into the audit trail. See actor() below.
    request.state.principal = principal
    allowed, status, reason = authorize(principal, request.method, path)
    if not allowed:
        return _deny(status, reason)
    return await call_next(request)


async def current_actor(request: Request,
                        x_analyst: Annotated[str | None, Header()] = None) -> str:
    """FastAPI dependency: the identity to record for this write.

    Routes take `who: Annotated[str, Depends(current_actor)]` instead of reading the
    `x-analyst` header themselves. Two reasons this is a dependency rather than a
    `Request` parameter threaded through every handler:

    * it is one uniform edit per route instead of a signature change that reorders
      positional arguments — which silently broke callers the first time;
    * handlers stay directly callable in tests by passing a plain string, so the test
      suite does not need to fake a Request just to name an analyst.
    """
    who, _ = actor(request, x_analyst)
    return who


async def current_mfa(request: Request) -> bool | None:
    """FastAPI dependency: did the principal sign in with a second factor? None without one."""
    principal = getattr(getattr(request, "state", None), "principal", None)
    return principal.mfa if principal is not None else None


async def current_role(request: Request) -> str | None:
    """FastAPI dependency: the authenticated principal's role, or None without one."""
    principal = getattr(getattr(request, "state", None), "principal", None)
    return principal.role if principal is not None else None


async def current_actor_source(request: Request,
                               x_analyst: Annotated[str | None, Header()] = None) -> str:
    """Companion to `current_actor`: HOW the identity was established.

    Separate dependency rather than a tuple, so the common case — a route that only needs
    the name — stays a plain string and handlers remain directly callable in tests.
    """
    _, src = actor(request, x_analyst)
    return src


def actor(request, x_analyst: str | None = None) -> tuple[str, str]:
    """Who to record for a write. Returns (name, source).

    The authenticated principal ALWAYS wins. `x-analyst` is honoured only when no
    principal exists — which is the dev/demo path where `auth_required` is false and
    there is no identity to contradict it.

    That ordering is the whole point. An audit trail an authenticated caller can forge by
    setting a header is not an audit trail, and this endpoint's records feed the
    two-person approval story. The source is returned so callers can persist it: "we know
    this was alice" and "the client said alice" are different claims and should never be
    stored as though they were the same one.
    """
    principal = getattr(getattr(request, "state", None), "principal", None)
    if principal is not None:
        return principal.user, f"authenticated:{principal.source}"
    if name := getattr(getattr(request, "state", None), "signed_in", None):
        return name, "session-not-enforced"
    if x_analyst:
        return x_analyst, "unauthenticated-header"
    return "anonymous", "none"
