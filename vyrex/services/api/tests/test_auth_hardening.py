"""Identity hardening (review fix D1.4).

Each of these was reproduced against a production-mode API before the fix:
  * forged X-Auth-Request-User/-Groups straight to the API port -> admin,
  * a group called "not-an-admin" -> admin (see test_auth_guard.test_role_from_groups),
  * admin / vyrex accepted in production,
  * unlimited password guessing,
plus: sessions that never expire, an access log that records any name a caller claims,
and response timing that reveals which usernames exist.

Pure tests run anywhere; DB-backed ones skip without Postgres and must run against a
throwaway database (scripts/test-live.sh).
"""
from __future__ import annotations

import asyncio
import os
import stat
import uuid

import psycopg
import pytest
from fastapi import HTTPException

from app import access_audit, auth_guard, db, mfa, schema
from app.auth_guard import Principal
from app.config import settings
from app.routers import auth


class _Headers(dict):
    def get(self, k, default=None):                      # case-insensitive, like Starlette
        return super().get(k.lower(), default)


class _Req:
    def __init__(self, headers=None, principal=None, host="203.0.113.7"):
        self.headers = _Headers({k.lower(): v for k, v in (headers or {}).items()})

        class _S: pass
        self.state = _S()
        if principal is not None:
            self.state.principal = principal

        class _C: pass
        self.client = _C()
        self.client.host = host


FORGED = {"X-Auth-Request-User": "mallory", "X-Auth-Request-Groups": "soc-admin"}


# ---------------------------------------------------------------- proxy trust ---
def test_forged_identity_headers_are_ignored_without_the_proxy_secret(monkeypatch):
    monkeypatch.setattr(settings, "proxy_shared_secret", "")
    assert asyncio.run(auth_guard.resolve_principal(_Req(FORGED))) is None


def test_forged_identity_headers_with_a_wrong_secret_are_ignored(monkeypatch):
    monkeypatch.setattr(settings, "proxy_shared_secret", "s3cret-from-vault")
    req = _Req({**FORGED, auth_guard.PROXY_SECRET_HEADER: "guess"})
    assert asyncio.run(auth_guard.resolve_principal(req)) is None


def test_the_trusted_proxy_is_still_honoured(monkeypatch):
    monkeypatch.setattr(settings, "proxy_shared_secret", "s3cret-from-vault")
    req = _Req({**FORGED, auth_guard.PROXY_SECRET_HEADER: "s3cret-from-vault"})
    p = asyncio.run(auth_guard.resolve_principal(req))
    # The identity provider performs the second factor for header identities (FR-SEC-04).
    assert p == Principal("mallory", "admin", "header", mfa=True)


def test_access_log_records_the_proven_identity_not_the_claimed_one(monkeypatch):
    monkeypatch.setattr(settings, "proxy_shared_secret", "")
    assert access_audit._who(_Req(FORGED)) == ("anonymous", None)
    assert access_audit._who(_Req({"x-analyst": "bob"})) == ("unverified:bob", None)
    assert access_audit._who(_Req(FORGED, principal=Principal("alice", "analyst", "session"))) \
        == ("alice", "analyst")


def test_unknown_username_costs_the_same_hashing_as_a_known_one(monkeypatch):
    """Otherwise response time tells an attacker which usernames exist."""
    calls = []
    real = auth._hash
    monkeypatch.setattr(auth, "_hash", lambda pw, salt, iters=auth.PBKDF2_ITERATIONS:
                        calls.append(iters) or real(pw, salt, iters))

    async def no_user(*a, **k):
        return None
    monkeypatch.setattr(auth.db, "fetch_one", no_user)
    assert asyncio.run(auth._verify("nobody", "x")) is None
    assert calls == [auth.PBKDF2_ITERATIONS], "a missing user must still pay for one full-cost pbkdf2"


# ------------------------------------------------------------------ DB-backed ---
def _db_available() -> bool:
    async def probe() -> bool:
        async with await psycopg.AsyncConnection.connect(
            f"{settings.postgres_dsn} connect_timeout=2"
        ) as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT 1")
        return True
    try:
        return asyncio.run(probe())
    except Exception:
        return False


needs_db = pytest.mark.skipif(not _db_available(), reason="no Postgres available")


@pytest.fixture()
def user():
    """A fresh user with a known password; removed afterwards."""
    schema.ensure_schema()
    name, pw = f"u-{uuid.uuid4().hex[:8]}", "correct horse battery"
    salt = os.urandom(16).hex()
    asyncio.run(db.execute(
        "INSERT INTO users (username, password_hash, salt, role) VALUES (%(u)s,%(h)s,%(s)s,'analyst')",
        {"u": name, "h": auth._hash(pw, salt), "s": salt}))
    yield name, pw
    asyncio.run(db.execute("DELETE FROM sessions WHERE username=%(u)s", {"u": name}))
    asyncio.run(db.execute("DELETE FROM users WHERE username=%(u)s", {"u": name}))


def _login(name, pw, host="203.0.113.7"):
    return asyncio.run(auth.login(auth.LoginIn(username=name, password=pw), _Req(host=host)))


@needs_db
def test_password_guessing_is_throttled_even_for_the_right_password(user):
    name, pw = user
    for i in range(settings.login_max_failures):
        with pytest.raises(HTTPException) as e:
            _login(name, f"wrong-{i}")
        assert e.value.status_code == 401
    with pytest.raises(HTTPException) as e:
        _login(name, pw)                                  # correct, but now locked
    assert e.value.status_code == 429 and "Retry-After" in e.value.headers


@needs_db
def test_throttle_also_applies_per_client_ip_across_usernames(user):
    """Spraying one guess across many usernames from one address is also bounded."""
    for i in range(settings.login_max_failures):
        with pytest.raises(HTTPException):
            _login(f"spray-{i}", "vyrex", host="198.51.100.9")
    with pytest.raises(HTTPException) as e:
        _login(user[0], user[1], host="198.51.100.9")
    assert e.value.status_code == 429


@needs_db
def test_a_successful_login_clears_the_users_failures(user):
    name, pw = user
    for i in range(settings.login_max_failures - 1):
        with pytest.raises(HTTPException):
            _login(name, f"wrong-{i}")
    assert _login(name, pw)["token"]
    with pytest.raises(HTTPException) as e:               # counter restarted, not at the limit
        _login(name, "wrong-again")
    assert e.value.status_code == 401


@needs_db
def test_sessions_expire(user):
    tok = _login(*user)["token"]
    req = _Req({"authorization": f"Bearer {tok}"})
    assert asyncio.run(auth_guard.resolve_principal(req)).user == user[0]
    asyncio.run(db.execute("UPDATE sessions SET expires_at = now() - interval '1 second' "
                           "WHERE token=%(t)s", {"t": auth_guard.session_key(tok)}))
    assert asyncio.run(auth_guard.resolve_principal(req)) is None
    assert asyncio.run(auth.me(authorization=f"Bearer {tok}")) == {"authenticated": False}


@needs_db
def test_pre_fix_sessions_without_expiry_are_not_honoured(user):
    tok = uuid.uuid4().hex
    asyncio.run(db.execute("INSERT INTO sessions (token, username, role) VALUES (%(t)s,%(u)s,'admin')",
                           {"t": tok, "u": user[0]}))
    assert asyncio.run(auth_guard.resolve_principal(_Req({"authorization": f"Bearer {tok}"}))) is None


@needs_db
def test_password_change_revokes_sessions_and_enforces_strength(user):
    name, pw = user
    tok = _login(name, pw)["token"]
    with pytest.raises(HTTPException) as e:
        asyncio.run(auth.change_password(auth.PasswordIn(username=name, old_password=pw,
                                                         new_password="short"), _Req()))
    assert e.value.status_code == 400
    asyncio.run(auth.change_password(auth.PasswordIn(username=name, old_password=pw,
                                                     new_password="a much longer passphrase"), _Req()))
    assert asyncio.run(auth.me(authorization=f"Bearer {tok}")) == {"authenticated": False}
    assert _login(name, "a much longer passphrase")["token"]


@needs_db
def test_production_never_seeds_demo_users_and_bootstraps_a_random_admin(monkeypatch, tmp_path):
    schema.ensure_schema()
    monkeypatch.setattr(settings, "soc_env", "production")
    pwfile = tmp_path / "initial-admin"
    monkeypatch.setattr(settings, "initial_admin_password_file", str(pwfile))
    saved = asyncio.run(db.fetch("SELECT * FROM users WHERE username IN ('admin','analyst','viewer')"))
    asyncio.run(db.execute("DELETE FROM users WHERE role='admin' OR username IN ('analyst','viewer')"))
    try:
        auth.seed_users()
        pw = pwfile.read_text().strip()
        assert len(pw) >= 20 and pw not in auth.DEMO_PASSWORDS
        assert stat.S_IMODE(pwfile.stat().st_mode) == 0o600
        assert not asyncio.run(db.fetch("SELECT 1 FROM users WHERE username IN ('analyst','viewer')"))
        # FR-SEC-04: in production the first admin must enrol a second factor before signing in.
        with pytest.raises(HTTPException) as e:
            _login("admin", pw)
        assert e.value.status_code == 401 and "enrol" in e.value.detail
        out = asyncio.run(auth.mfa_enroll(auth.MfaEnrollIn(username="admin", password=pw), _Req()))
        secret = mfa.base64.b32decode(out["secret"] + "=" * (-len(out["secret"]) % 8))
        asyncio.run(auth.mfa_confirm(auth.MfaConfirmIn(
            username="admin", password=pw, otp=mfa.hotp(secret, mfa.step_at(mfa.time.time() - 30))), _Req()))
        got = asyncio.run(auth.login(auth.LoginIn(username="admin", password=pw,
                                                  otp=mfa.hotp(secret, mfa.step_at())), _Req()))
        assert got["role"] == "admin" and got["mfa"] is True
        auth.seed_users()                                 # idempotent: no second admin, file untouched
        assert pwfile.read_text().strip() == pw
    finally:
        asyncio.run(db.execute("DELETE FROM sessions WHERE username='admin'"))
        asyncio.run(db.execute("DELETE FROM users WHERE username IN ('admin','analyst','viewer')"))
        for r in saved:
            asyncio.run(db.execute(
                "INSERT INTO users (username, password_hash, salt, role) VALUES (%(username)s,"
                "%(password_hash)s,%(salt)s,%(role)s) ON CONFLICT (username) DO NOTHING", r))


@needs_db
def test_an_unwritable_password_file_leaves_no_admin_behind(monkeypatch, tmp_path):
    """The chart's root filesystem is read-only: the admin used to be created anyway, with a
    password nobody could read, and every later boot skipped the step."""
    schema.ensure_schema()
    monkeypatch.setattr(settings, "soc_env", "production")
    monkeypatch.setattr(settings, "initial_admin_password_file", str(tmp_path / "no-such-dir" / "pw"))
    saved = asyncio.run(db.fetch("SELECT * FROM users WHERE role='admin'"))
    asyncio.run(db.execute("DELETE FROM users WHERE role='admin'"))
    try:
        auth.seed_users()
        assert not asyncio.run(db.fetch("SELECT 1 FROM users WHERE role='admin'"))
        monkeypatch.setattr(settings, "initial_admin_password_file", str(tmp_path / "pw"))
        auth.seed_users()                                 # the next boot can still do it
        assert (tmp_path / "pw").read_text().strip()
        assert asyncio.run(db.fetch("SELECT 1 FROM users WHERE username='admin'"))
    finally:
        asyncio.run(db.execute("DELETE FROM users WHERE username='admin'"))
        for r in saved:
            asyncio.run(db.execute(
                "INSERT INTO users (username, password_hash, salt, role) VALUES (%(username)s,"
                "%(password_hash)s,%(salt)s,%(role)s) ON CONFLICT (username) DO NOTHING", r))


def test_production_waits_for_the_database_then_gives_up(monkeypatch):
    calls = []

    class Conn:
        def close(self): pass

    def connect(*_a, **_k):
        calls.append(1)
        if len(calls) < 3:
            raise schema.psycopg.OperationalError("refused")
        return Conn()
    monkeypatch.setattr(schema.psycopg, "connect", connect)
    schema.wait_for_database(timeout_s=5, every_s=0)
    assert len(calls) == 3                                # kept trying until it answered

    def never(*_a, **_k):
        raise schema.psycopg.OperationalError("refused")
    monkeypatch.setattr(schema.psycopg, "connect", never)
    with pytest.raises(RuntimeError, match="not reachable"):
        schema.wait_for_database(timeout_s=0, every_s=0)


@needs_db
def test_production_refuses_a_legacy_demo_password(monkeypatch):
    schema.ensure_schema()
    name, salt = f"legacy-{uuid.uuid4().hex[:6]}", os.urandom(16).hex()
    asyncio.run(db.execute(
        "INSERT INTO users (username, password_hash, salt, role) VALUES (%(u)s,%(h)s,%(s)s,'admin')",
        {"u": name, "h": auth._hash("vyrex", salt), "s": salt}))
    monkeypatch.setattr(settings, "soc_env", "production")
    try:
        with pytest.raises(HTTPException) as e:
            _login(name, "vyrex")
        assert e.value.status_code == 403
    finally:
        asyncio.run(db.execute("DELETE FROM users WHERE username=%(u)s", {"u": name}))



# -------------------- per-IP throttle behind the console proxy (review finding) ----
def _via(peer, real_ip=None):
    return _Req(headers={"X-Real-IP": real_ip} if real_ip else None, host=peer)


def test_the_proxys_real_ip_is_used_only_when_the_peer_is_a_trusted_proxy(monkeypatch):
    monkeypatch.setattr(settings, "trusted_proxies", "10.9.9.9,172.30.0.0/16")
    monkeypatch.setattr(auth, "_PROXY_CACHE", auth._NOT_LOOKED_UP)
    assert auth._client_ip(_via("10.9.9.9", "203.0.113.50")) == "203.0.113.50"
    assert auth._client_ip(_via("172.30.4.2", "203.0.113.51")) == "203.0.113.51"     # CIDR
    assert auth._client_ip(_via("198.51.100.4", "203.0.113.52")) == "198.51.100.4", "forged header ignored"
    assert auth._client_ip(_via("10.9.9.9", "not-an-ip")) == "10.9.9.9", "garbage header ignored"
    assert auth._client_ip(_via("10.9.9.9")) == "10.9.9.9"


def test_the_proxy_is_known_in_the_first_minute_after_the_machine_started(monkeypatch):
    monkeypatch.setattr(settings, "trusted_proxies", "10.9.9.9")
    monkeypatch.setattr(auth, "_PROXY_CACHE", auth._NOT_LOOKED_UP)
    monkeypatch.setattr(auth.time, "monotonic", lambda: 5.0)
    assert auth._client_ip(_via("10.9.9.9", "203.0.113.50")) == "203.0.113.50"


@needs_db
def test_failures_from_one_user_behind_the_proxy_do_not_lock_out_another(user, monkeypatch):
    """Before: every login through the console shared the proxy's IP, so 5 failures from
    anyone locked out everyone (admin with the right password got 429)."""
    monkeypatch.setattr(settings, "trusted_proxies", "10.9.9.9")
    monkeypatch.setattr(auth, "_PROXY_CACHE", auth._NOT_LOOKED_UP)
    name, pw = user

    def login(n, p, real):
        return asyncio.run(auth.login(auth.LoginIn(username=n, password=p), _via("10.9.9.9", real)))
    for i in range(settings.login_max_failures):
        with pytest.raises(HTTPException):
            login(f"spray-{uuid.uuid4().hex[:6]}", "guess", "198.51.100.66")     # attacker
    assert login(name, pw, "203.0.113.77")["token"], "another client through the same proxy signs in"
    with pytest.raises(HTTPException) as e:
        login(name, pw, "198.51.100.66")
    assert e.value.status_code == 429, "the attacker's own address is still throttled"
