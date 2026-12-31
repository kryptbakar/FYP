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
- Accounts that never sign in again would keep a weak hash forever, so
  `python -m app.passwords weak-hashes [--force-reset]` lists them (and can retire their
  hash), and the API logs how many there are at startup (app/passwords.py). A retired hash
  is the marker `reset_required$0$`: nothing verifies against it, sign-in answers 403 with
  what to do, and an administrator sets a new password (`python -m app.passwords set-password`).
- The role is read from `users` on every request (auth_guard), not from the session.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import logging
import os
import secrets
import socket
import time
from functools import lru_cache
from typing import Annotated

import psycopg
from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel

from .. import audit, db, mfa, qr, ratelimit, roles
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
# A hash retired by `python -m app.passwords weak-hashes --force-reset`: it holds no digest,
# so no password matches it, and sign-in says that an administrator must set a new one.
RESET_ALG = "reset_required"
RESET_MARKER = f"{RESET_ALG}$0$"
RESET_MESSAGE = ("this account's password was retired by an administrator because its stored hash "
                 "was below the password policy: ask an administrator to set a new one "
                 "(on the server: make password WHO=<name>, or python -m app.passwords set-password)")


def _hash(password: str, salt_hex: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    """A self-describing hash: algorithm, iterations and digest, so a weak setting is visible."""
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), iterations)
    return f"{HASH_ALG}${iterations}${dk.hex()}"


def hash_params(stored: str) -> tuple[str, int]:
    """(algorithm, iterations) of a stored hash; bare hex is the legacy 120,000-iteration form."""
    if "$" in stored:
        parts = stored.split("$", 2)
        try:
            return parts[0], int(parts[1])
        except (IndexError, ValueError):     # a foreign format (e.g. bcrypt's $2b$...): never verifies
            return "unknown", 0
    return HASH_ALG, LEGACY_ITERATIONS


def _check(password: str, salt_hex: str, stored: str) -> bool:
    alg, iters = hash_params(stored)
    if alg != HASH_ALG:
        # Same work as a real check, so a foreign or retired hash does not answer faster
        # (which would tell a caller the account exists).
        hmac.compare_digest(_hash(password, _DUMMY_SALT), _DUMMY_HASH)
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
        if _production():   # without it there is no administrator: say so, do not whisper
            log.error("production first boot: no admin account was created: %s", e)
        else:
            log.info("seed users deferred: %s", e)


def _bootstrap_admin(conn) -> None:
    """Production first boot: one admin with a random password, written to a 0600 file.

    The password is never logged — only the file's path — because container logs are
    typically shipped and retained far more widely than a file inside the container.

    The account and the file stand or fall together. The row used to be committed first, so
    when the file could not be written (the chart's read-only root filesystem) the admin
    existed with a password nobody had seen, and later boots skipped the step: locked out.
    A second replica booting at the same moment creates nothing and writes nothing.
    """
    if conn.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone():
        return
    pw = secrets.token_urlsafe(18)
    salt = os.urandom(16).hex()
    path = settings.initial_admin_password_file
    with conn.transaction():
        if not conn.execute(
                "INSERT INTO users (username, password_hash, salt, role) VALUES ('admin',%s,%s,'admin') "
                "ON CONFLICT (username) DO NOTHING RETURNING username", (_hash(pw, salt), salt)).fetchone():
            return
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(pw + "\n")
    log.warning("production first boot: created user 'admin' with a random password in %s "
                "- sign in with it, then change it under Account", path)


def _token(authorization: str | None) -> str:
    return (authorization or "").removeprefix("Bearer ").strip()


# Never looked up. Not 0.0: monotonic() counts from the machine's start, so in the first minute after
# a boot "at 0" looked fresh, and everybody behind the console shared one sign-in throttle.
_NOT_LOOKED_UP: tuple[float, list] = (float("-inf"), [])
_PROXY_CACHE = _NOT_LOOKED_UP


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
        "SELECT username, password_hash, salt, role, totp_secret, coalesce(totp_enabled, false) AS totp_enabled, "
        "totp_last_step, totp_pending, disabled_at FROM users WHERE username=%(u)s", {"u": username})
    ok = _check(password, u["salt"] if u else _DUMMY_SALT, u["password_hash"] if u else _DUMMY_HASH)
    if u and hash_params(u["password_hash"])[0] == RESET_ALG:
        # Retired weak hash (FR-SEC-06 c): no password can match, so say what to do instead
        # of a bare 401 that would send the user round the throttle.
        raise HTTPException(403, RESET_MESSAGE)
    if not (u and ok):
        return None
    if u["disabled_at"]:                   # said only to somebody who knows the password
        raise HTTPException(403, "this account is switched off: ask an administrator")
    if hash_params(u["password_hash"]) != (HASH_ALG, PBKDF2_ITERATIONS):
        # The only moment the plaintext is available: upgrade a legacy or weaker hash now.
        # Only if the hash is still the one just verified: an administrator's set-password or
        # --force-reset that committed meanwhile must not be overwritten (review 2026-12-19).
        salt = os.urandom(16).hex()
        row = await db.execute(
            "UPDATE users SET password_hash=%(h)s, salt=%(s)s WHERE username=%(u)s AND password_hash=%(old)s "
            "RETURNING password_hash",
            {"h": _hash(password, salt), "s": salt, "u": u["username"], "old": u["password_hash"]})
        if row:
            u = {**u, "password_hash": row["password_hash"]}
    return u


class LoginIn(BaseModel):
    username: str
    password: str
    otp: str | None = None          # 6-digit authenticator code (FR-SEC-04)


class MfaEnrollIn(BaseModel):
    username: str
    password: str
    otp: str | None = None          # a code of the authenticator in use, to move to another phone


class MfaConfirmIn(BaseModel):
    username: str
    password: str
    otp: str


async def _second_factor(u: dict, otp: str | None) -> bool:
    """Check the code (if any) for user row `u`. True = a second factor was presented and
    accepted; False = none required and none given. Raises 401 when one is needed and
    missing or wrong. The accepted step is stored, so a code works exactly once."""
    enrolled = bool(u.get("totp_enabled") and u.get("totp_secret"))
    if not enrolled:
        if mfa.required_for(u["role"]):
            raise HTTPException(401, "a second factor is required for this account: enrol an "
                                     "authenticator app first, then sign in with its code")
        return False
    if not otp:
        raise HTTPException(401, "authenticator code required")
    step = mfa.verify(mfa.unseal(u["totp_secret"]), otp, u.get("totp_last_step"))
    if step is None:
        raise HTTPException(401, "invalid or already-used authenticator code")
    stored = await db.execute(
        "UPDATE users SET totp_last_step=%(s)s WHERE username=%(u)s "
        "AND (totp_last_step IS NULL OR totp_last_step < %(s)s) RETURNING username",
        {"s": step, "u": u["username"]})
    if stored is None:             # a concurrent sign-in used the same code first
        raise HTTPException(401, "invalid or already-used authenticator code")
    return True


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
        raise HTTPException(403, "the demo password is refused in production: set a new one first")
    try:
        used_mfa = await _second_factor(u, c.otp)
    except HTTPException:
        # A wrong code counts towards the same throttle. Being asked for one does not: that is the
        # first half of every normal sign-in, and five of them locked a whole shared address out.
        if c.otp and u["totp_enabled"]:
            for k in keys:
                ratelimit.record_failure(k)
        raise
    ratelimit.clear_failures(keys[0])
    token = secrets.token_urlsafe(32)
    # The session exists only if the password this sign-in verified is still the stored one: a
    # reset or set-password committed in between (which also ends the user's sessions) wins.
    made = await db.execute(
        "INSERT INTO sessions (token, username, role, expires_at, mfa) "
        "SELECT %(t)s,%(u)s,%(r)s, now() + make_interval(secs => %(ttl)s), %(m)s "
        "WHERE EXISTS (SELECT 1 FROM users WHERE username=%(u)s AND password_hash=%(h)s AND disabled_at IS NULL) RETURNING username",
        {"t": session_key(token), "u": u["username"], "r": u["role"], "ttl": settings.session_ttl_s,
         "m": used_mfa, "h": u["password_hash"]})
    if not made:
        raise HTTPException(401, "the password was changed or reset during sign-in: sign in again")
    await db.execute("DELETE FROM sessions WHERE expires_at IS NULL OR expires_at < now()")
    await db.execute("UPDATE users SET last_login_at = now() WHERE username = %(u)s", {"u": u["username"]})
    return {"token": token, "user": u["username"], "role": u["role"], "mfa": used_mfa,
            "expires_in": settings.session_ttl_s}


async def _known(username: str, password: str, request: Request | None) -> tuple[dict, list[str]]:
    """The user whose password this is, counted against the same limit as a sign-in."""
    keys = _throttle_keys(username, request)
    _check_throttle(keys)
    u = await _verify(username, password)
    if not u:
        for k in keys:
            ratelimit.record_failure(k)
        raise HTTPException(401, "invalid username or password")
    return u, keys


@router.post("/auth/mfa/enroll", summary="Start authenticator enrolment (authenticated by password)")
async def mfa_enroll(e: MfaEnrollIn, request: Request = None) -> dict:  # type: ignore[assignment]
    """Returns a NEW secret, as text, as an otpauth:// address and as a QR code to scan.
    Nothing changes until /auth/mfa/confirm proves the authenticator works. An account that
    already has an active factor needs a current code of it as well (an attacker holding only the
    password must not be able to replace the second factor). With the phone lost:
    `python -m app.mfa reset`."""
    u, keys = await _known(e.username, e.password, request)
    if u["totp_enabled"]:
        if not e.otp:
            raise HTTPException(409, "a second factor is already active for this account: give a current code of it to move to another phone")
        try:
            await _second_factor(u, e.otp)
        except HTTPException:
            for k in keys:
                ratelimit.record_failure(k)
            raise
    secret = mfa.new_secret()
    await db.execute("UPDATE users SET totp_pending=%(s)s WHERE username=%(u)s", {"s": mfa.seal(secret), "u": u["username"]})
    uri = mfa.otpauth_uri(u["username"], secret)
    return {"secret": mfa.b32(secret), "otpauth_uri": uri, "qr": qr.matrix(uri), "next": "POST /auth/mfa/confirm with a current code"}


@router.post("/auth/mfa/confirm", summary="Activate the authenticator with a current code")
async def mfa_confirm(c: MfaConfirmIn, request: Request = None) -> dict:  # type: ignore[assignment]
    u, keys = await _known(c.username, c.password, request)
    if not u["totp_pending"]:
        raise HTTPException(409, "no authenticator is being set up for this account: start again")
    step = mfa.verify(mfa.unseal(u["totp_pending"]), c.otp, None)
    if step is None:
        for k in keys:
            ratelimit.record_failure(k)
        raise HTTPException(401, "invalid authenticator code")
    async with db.transaction() as conn:
        row = await db.tx_execute(conn, """UPDATE users SET totp_secret=totp_pending, totp_pending=NULL, totp_enabled=true, totp_last_step=%(s)s
            WHERE username=%(u)s AND totp_pending=%(p)s RETURNING username""", {"s": step, "u": u["username"], "p": u["totp_pending"]})
        if row is None:
            raise HTTPException(409, "the set-up was started again somewhere else: use the newest code")
        # Sessions opened before the factor existed were never second-factor sessions; end them.
        await db.tx_execute(conn, "DELETE FROM sessions WHERE username=%(u)s", {"u": u["username"]})
        await audit.append_tx(conn, None, "mfa_enrolled", u["username"], {"username": u["username"], "replaced": bool(u["totp_enabled"])})
    return {"ok": True, "mfa": "active", "sessions_revoked": True}


@router.post("/auth/mfa/off", summary="Give up the second factor (password and a current code; not where the role needs one)")
async def mfa_off(c: MfaConfirmIn, request: Request = None) -> dict:  # type: ignore[assignment]
    u, keys = await _known(c.username, c.password, request)
    if not u["totp_enabled"]:
        raise HTTPException(409, "no second factor is active for this account")
    if mfa.required_for(u["role"]):
        raise HTTPException(403, f"on this site the {u['role']} role needs a second factor")
    try:
        await _second_factor(u, c.otp)
    except HTTPException:
        for k in keys:
            ratelimit.record_failure(k)
        raise
    async with db.transaction() as conn:
        await db.tx_execute(conn, "UPDATE users SET totp_secret=NULL, totp_pending=NULL, totp_enabled=false, totp_last_step=NULL WHERE username=%(u)s",
                            {"u": u["username"]})
        await audit.append_tx(conn, None, "mfa_off", u["username"], {"username": u["username"]})
    return {"ok": True, "mfa": "off"}


@router.post("/auth/password", summary="Change a password (authenticated by the old one)")
async def change_password(p: PasswordIn, request: Request = None) -> dict:  # type: ignore[assignment]
    u, keys = await _known(p.username, p.old_password, request)
    new = p.new_password
    if len(new) < MIN_PASSWORD_LEN or new in DEMO_PASSWORDS or new == p.old_password:
        raise HTTPException(400, f"new password must be at least {MIN_PASSWORD_LEN} characters, "
                                 "differ from the old one, and not be a demo password")
    salt = os.urandom(16).hex()
    async with db.transaction() as conn:
        await db.tx_execute(conn, "UPDATE users SET password_hash=%(h)s, salt=%(s)s WHERE username=%(u)s",
                            {"h": _hash(new, salt), "s": salt, "u": u["username"]})
        # A rotated password must end every session the old one opened.
        await db.tx_execute(conn, "DELETE FROM sessions WHERE username=%(u)s", {"u": u["username"]})
        await audit.append_tx(conn, None, "password_changed", u["username"], {"username": u["username"]})
    ratelimit.clear_failures(keys[0])
    return {"ok": True, "sessions_revoked": True}


@lru_cache(maxsize=4)
def _is_demo(stored: str, salt: str) -> bool:
    return any(_check(pw, salt, stored) for pw in DEMO_PASSWORDS)


async def demo_open() -> bool:
    """Do the demo accounts still have the password everybody knows? Then the sign-in page may say it."""
    if _production():
        return False
    u = await db.fetch_one("SELECT password_hash, salt FROM users WHERE username='admin' AND disabled_at IS NULL")
    return bool(u and u["salt"]) and await asyncio.to_thread(_is_demo, u["password_hash"], u["salt"])


@router.get("/auth/me", summary="Current session (from bearer token)")
async def me(authorization: Annotated[str | None, Header()] = None) -> dict:
    token = _token(authorization)
    s = await db.fetch_one(
        "SELECT s.username, s.expires_at, coalesce(s.mfa, false) AS mfa, u.role, u.role_granted_at, coalesce(u.totp_enabled, false) AS enrolled "
        "FROM sessions s JOIN users u ON u.username = s.username "
        "WHERE s.token=%(t)s AND s.expires_at > now() AND u.disabled_at IS NULL", {"t": session_key(token)}) if token else None
    if not s:
        return {"authenticated": False}
    return {"authenticated": True, "user": s["username"], "role": s["role"], "until": s["expires_at"], "password_min": MIN_PASSWORD_LEN,
            "mfa": s["mfa"], "mfa_enrolled": s["enrolled"], "mfa_required": mfa.required_for(s["role"]),
            "counts_from": roles.counts_from(s["role_granted_at"]) if s["role"] == "approver" else None}


@router.get("/auth/hint", summary="May the sign-in page name the demo accounts?")
async def hint() -> dict:
    return {"demo": await demo_open(), "password_min": MIN_PASSWORD_LEN}


@router.post("/auth/logout", summary="Invalidate the current session")
async def logout(authorization: Annotated[str | None, Header()] = None) -> dict:
    token = _token(authorization)
    if token:
        await db.execute("DELETE FROM sessions WHERE token=%(t)s", {"t": session_key(token)})
    return {"ok": True}
