"""Local authentication for the console — a login gate with real password hashing + RBAC.

Complements the production SSO path (Keycloak/oauth2-proxy in K3s): a self-contained login
so the running console actually requires credentials and carries a role. Passwords are
pbkdf2-hashed; sessions are opaque bearer tokens.

Hardening (review fix D1.4):
- **No demo users in production.** Development still seeds admin/analyst/viewer with the
  documented demo password; production instead creates `admin` once with a RANDOM password
  written to `initial_admin_password_file` (0600), and refuses the demo password at login.
- **Sessions expire** (`session_ttl_s`); they used to live forever.
- **Throttled sign-in**: `login_max_failures` per username AND per client IP per window.
- **Constant-time** hash comparison, and an unknown username costs the same pbkdf2 work as a
  known one, so response time no longer reveals which usernames exist.
- **POST /auth/password** rotates a password (authenticated by the old one) and revokes the
  user's other sessions — the way off a first-boot or demo password.

Leak resistance (FR-SEC-06):
- **Sessions are stored as SHA-256 digests** (`auth_guard.session_key`); the table never holds
  a token that can be presented. Rows from before (raw tokens) are deleted by the schema step.
- **Password hashes record their algorithm and parameters**: `pbkdf2_sha256$600000$<hex>`
  (OWASP's PBKDF2-HMAC-SHA256 minimum). Legacy bare-hex hashes are 120,000 iterations; they
  still verify and are re-hashed at 600,000 the next time that user signs in.
- The role is read from `users` on every request (auth_guard), not from the session.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import os
import secrets
import socket
import time
from typing import Annotated

import psycopg
from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel

from .. import db, ratelimit
from ..auth_guard import session_key
from ..config import settings

log = logging.getLogger("api.auth")
router = APIRouter(tags=["auth"])

# Development-only demo users (same password, different roles). Never seeded in production.
# Two approvers, because approving containment is its own role (FR-SEC-05) and the
# two-person rule needs two of them; administrators may not approve.
SEED_USERS = [("admin", "vyrex", "admin"), ("analyst", "vyrex", "analyst"), ("viewer", "vyrex", "viewer"),
              ("approver", "vyrex", "approver"), ("approver2", "vyrex", "approver")]
DEMO_PASSWORDS = frozenset(pw for _, pw, _ in SEED_USERS)
MIN_PASSWORD_LEN = 12

# Burned when the username does not exist, so a miss costs the same pbkdf2 work as a hit.
_DUMMY_SALT = os.urandom(16).hex()


PBKDF2_ITERATIONS = 600_000          # OWASP Password Storage Cheat Sheet, PBKDF2-HMAC-SHA256
LEGACY_ITERATIONS = 120_000          # what bare-hex hashes (before FR-SEC-06) used
HASH_ALG = "pbkdf2_sha256"


def _hash(password: str, salt_hex: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    """A self-describing hash: algorithm, iterations and digest, so a weak setting is visible."""
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), iterations)
    return f"{HASH_ALG}${iterations}${dk.hex()}"


def hash_params(stored: str) -> tuple[str, int]:
    """(algorithm, iterations) of a stored hash; bare hex is the legacy 120,000-iteration form."""
    if "$" in stored:
        alg, iters, _ = stored.split("$", 2)
        return alg, int(iters)
    return HASH_ALG, LEGACY_ITERATIONS


def _check(password: str, salt_hex: str, stored: str) -> bool:
    alg, iters = hash_params(stored)
    if alg != HASH_ALG:
        return False
    candidate = _hash(password, salt_hex, iters)
    expected = stored if "$" in stored else f"{HASH_ALG}${iters}${stored}"
    return hmac.compare_digest(candidate, expected)


_DUMMY_HASH = _hash("unused", _DUMMY_SALT)


def _production() -> bool:
    return settings.soc_env.lower() == "production"


def seed_users() -> None:
    """Called once at API startup (idempotent)."""
    try:
        with psycopg.connect(settings.postgres_dsn, autocommit=True) as conn:
            if _production():
                _bootstrap_admin(conn)
                return
            for username, pw, role in SEED_USERS:
                salt = os.urandom(16).hex()
                # Demo configuration, not a grant: no cooling-off (role_granted_at NULL).
                conn.execute(
                    "INSERT INTO users (username, password_hash, salt, role) VALUES (%s,%s,%s,%s) "
                    "ON CONFLICT (username) DO NOTHING",
                    (username, _hash(pw, salt), salt, role))
        log.info("seed users ready")
    except Exception as e:
        log.info("seed users deferred: %s", e)


def _bootstrap_admin(conn) -> None:
    """Production first boot: one admin with a random password, written to a 0600 file.

    The password is never logged — only the file's path — because container logs are
    typically shipped and retained far more widely than a file inside the container.
    """
    if conn.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone():
        return
    pw = secrets.token_urlsafe(18)
    salt = os.urandom(16).hex()
    conn.execute(
        "INSERT INTO users (username, password_hash, salt, role) VALUES ('admin',%s,%s,'admin') "
        "ON CONFLICT (username) DO NOTHING", (_hash(pw, salt), salt))
    path = settings.initial_admin_password_file
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(pw + "\n")
    log.warning("production first boot: created user 'admin' with a random password in %s "
                "- sign in, then rotate it with POST /auth/password", path)


def _token(authorization: str | None) -> str:
    return (authorization or "").removeprefix("Bearer ").strip()


_PROXY_CACHE: tuple[float, list] = (0.0, [])


def _trusted_proxy_nets() -> list:
    """The networks whose X-Real-IP header is believed (settings.trusted_proxies: hostnames,
    IPs or CIDRs). Hostnames are resolved and cached for 60 s; one that does not resolve
    here (the API running outside compose) is simply skipped."""
    global _PROXY_CACHE
    ts, nets = _PROXY_CACHE
    if time.monotonic() - ts < 60:
        return nets
    out = []
    for item in (x.strip() for x in settings.trusted_proxies.split(",")):
        if not item:
            continue
        try:
            out.append(ipaddress.ip_network(item, strict=False))
            continue
        except ValueError:
            pass
        try:
            out += [ipaddress.ip_network(info[4][0]) for info in socket.getaddrinfo(item, None)]
        except OSError:
            pass
    _PROXY_CACHE = (time.monotonic(), out)
    return out


def _client_ip(request: Request | None) -> str:
    """The address the per-IP login throttle counts.

    Behind the console's nginx (or the K3s ingress) every request's peer is the proxy, so
    the per-IP key used to be ONE key shared by every user: five wrong passwords from
    anyone locked everyone out for 15 minutes, admin with the right password included.
    The proxy's X-Real-IP is now used, but only when the peer really is a trusted proxy;
    from any other caller the header is ignored, so it cannot be forged to dodge the limit.
    """
    if request is None or not request.client:
        return "unknown"
    peer = request.client.host
    real = (request.headers.get("x-real-ip") or "").strip()
    if real:
        try:
            if any(ipaddress.ip_address(peer) in n for n in _trusted_proxy_nets()):
                return str(ipaddress.ip_address(real))
        except ValueError:            # peer or header is not an IP address
            pass
    return peer


def _throttle_keys(username: str, request: Request | None) -> tuple[str, str]:
    return f"user:{username.strip().lower()}", f"ip:{_client_ip(request)}"


def _check_throttle(keys: tuple[str, ...]) -> None:
    for k in keys:
        try:
            ratelimit.check_failures(k, settings.login_max_failures, settings.login_failure_window_s)
        except ratelimit.RateLimited as e:
            raise HTTPException(429, e.detail, headers={"Retry-After": str(e.retry_after)}) from e


async def _verify(username: str, password: str) -> dict | None:
    """The user row if the password matches, else None — in constant work either way."""
    u = await db.fetch_one(
        "SELECT username, password_hash, salt, role FROM users WHERE username=%(u)s", {"u": username})
    ok = _check(password, u["salt"] if u else _DUMMY_SALT, u["password_hash"] if u else _DUMMY_HASH)
    if not (u and ok):
        return None
    if hash_params(u["password_hash"]) != (HASH_ALG, PBKDF2_ITERATIONS):
        # The only moment the plaintext is available: upgrade a legacy or weaker hash now.
        salt = os.urandom(16).hex()
        await db.execute("UPDATE users SET password_hash=%(h)s, salt=%(s)s WHERE username=%(u)s",
                         {"h": _hash(password, salt), "s": salt, "u": u["username"]})
    return u


class LoginIn(BaseModel):
    username: str
    password: str


class PasswordIn(BaseModel):
    username: str
    old_password: str
    new_password: str


@router.post("/auth/login", summary="Log in (returns a session token + role)")
async def login(c: LoginIn, request: Request = None) -> dict:  # type: ignore[assignment]
    keys = _throttle_keys(c.username, request)
    _check_throttle(keys)
    u = await _verify(c.username, c.password)
    if not u:
        for k in keys:
            ratelimit.record_failure(k)
        raise HTTPException(401, "invalid username or password")
    if _production() and c.password in DEMO_PASSWORDS:
        # Legacy rows seeded before this fix still carry the demo password.
        raise HTTPException(403, "the demo password is refused in production: "
                                 "set a new one with POST /auth/password")
    ratelimit.clear_failures(keys[0])
    token = secrets.token_urlsafe(32)
    await db.execute(
        "INSERT INTO sessions (token, username, role, expires_at) "
        "VALUES (%(t)s,%(u)s,%(r)s, now() + make_interval(secs => %(ttl)s))",
        {"t": session_key(token), "u": u["username"], "r": u["role"], "ttl": settings.session_ttl_s})
    await db.execute("DELETE FROM sessions WHERE expires_at IS NULL OR expires_at < now()")
    return {"token": token, "user": u["username"], "role": u["role"],
            "expires_in": settings.session_ttl_s}


@router.post("/auth/password", summary="Change a password (authenticated by the old one)")
async def change_password(p: PasswordIn, request: Request = None) -> dict:  # type: ignore[assignment]
    keys = _throttle_keys(p.username, request)
    _check_throttle(keys)
    u = await _verify(p.username, p.old_password)
    if not u:
        for k in keys:
            ratelimit.record_failure(k)
        raise HTTPException(401, "invalid username or password")
    new = p.new_password
    if len(new) < MIN_PASSWORD_LEN or new in DEMO_PASSWORDS or new == p.old_password:
        raise HTTPException(400, f"new password must be at least {MIN_PASSWORD_LEN} characters, "
                                 "differ from the old one, and not be a demo password")
    salt = os.urandom(16).hex()
    await db.execute("UPDATE users SET password_hash=%(h)s, salt=%(s)s WHERE username=%(u)s",
                     {"h": _hash(new, salt), "s": salt, "u": u["username"]})
    # A rotated password must end every session the old one opened.
    await db.execute("DELETE FROM sessions WHERE username=%(u)s", {"u": u["username"]})
    ratelimit.clear_failures(keys[0])
    return {"ok": True, "sessions_revoked": True}


@router.get("/auth/me", summary="Current session (from bearer token)")
async def me(authorization: Annotated[str | None, Header()] = None) -> dict:
    token = _token(authorization)
    if not token:
        return {"authenticated": False}
    s = await db.fetch_one(
        "SELECT s.username, u.role FROM sessions s JOIN users u ON u.username = s.username "
        "WHERE s.token=%(t)s AND s.expires_at > now()", {"t": session_key(token)})
    if not s:
        return {"authenticated": False}
    return {"authenticated": True, "user": s["username"], "role": s["role"]}


@router.post("/auth/logout", summary="Invalidate the current session")
async def logout(authorization: Annotated[str | None, Header()] = None) -> dict:
    token = _token(authorization)
    if token:
        await db.execute("DELETE FROM sessions WHERE token=%(t)s", {"t": session_key(token)})
    return {"ok": True}
