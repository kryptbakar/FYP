"""FR-SEC-06: a database or backup leak yields no usable credential.

Fit criterion: (a) the sessions table holds 0 tokens that can be presented; (b) revoking a
role denies the next request (test_roles.py); (c) each password hash records its algorithm
and parameters, and none uses fewer than 600,000 PBKDF2 iterations or a weaker setting.

DB-backed tests run against the throwaway database only.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import uuid

import psycopg
import pytest

from app import auth_guard, db, schema
from app.config import settings
from app.routers import auth
from app.routers import users as U

run = asyncio.run


def _db_available() -> bool:
    async def probe() -> bool:
        async with await psycopg.AsyncConnection.connect(f"{settings.postgres_dsn} connect_timeout=2") as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT 1")
        return True
    try:
        return run(probe())
    except Exception:
        return False


needs_db = pytest.mark.skipif(not _db_available(), reason="no Postgres available")


@pytest.fixture(scope="module", autouse=True)
def _schema():
    if _db_available():
        schema.ensure_schema()


class _Req:
    client = None

    def __init__(self):
        self.headers = {}


def _make_user(stored_hash_fn, pw="a long enough passphrase") -> str:
    name = f"sess-{uuid.uuid4().hex[:6]}"
    salt = os.urandom(16).hex()
    run(db.execute("INSERT INTO users (username, password_hash, salt, role) VALUES (%(u)s,%(h)s,%(s)s,'analyst')",
                   {"u": name, "h": stored_hash_fn(pw, salt), "s": salt}))
    return name


# ------------------------------------------------------------------ pure
def test_hashes_record_algorithm_and_iterations():
    h = auth._hash("pw", "00" * 16)
    assert h.startswith("pbkdf2_sha256$600000$")
    assert auth.hash_params(h) == ("pbkdf2_sha256", 600_000)
    assert auth.hash_params("ab" * 32) == ("pbkdf2_sha256", 120_000)      # legacy bare hex
    assert auth._check("pw", "00" * 16, h) and not auth._check("nope", "00" * 16, h)


def test_a_legacy_hash_still_verifies():
    salt = "11" * 16
    legacy = hashlib.pbkdf2_hmac("sha256", b"pw", bytes.fromhex(salt), 120_000).hex()
    assert auth._check("pw", salt, legacy)


def test_an_unknown_algorithm_never_verifies():
    assert not auth._check("pw", "00" * 16, "md5$1$abc")


def test_the_session_key_is_a_digest_not_the_token():
    tok = "t" * 43
    assert auth_guard.session_key(tok) == hashlib.sha256(tok.encode()).hexdigest() != tok


# ------------------------------------------------------------------ (a) sessions
@needs_db
def test_the_sessions_table_holds_no_presentable_token():
    name = _make_user(auth._hash)
    out = run(auth.login(auth.LoginIn(username=name, password="a long enough passphrase"), _Req()))
    rows = run(db.fetch("SELECT token FROM sessions WHERE username=%(u)s", {"u": name}))
    assert rows and all(r["token"] != out["token"] for r in rows)
    assert run(auth.me(authorization=f"Bearer {out['token']}"))["authenticated"] is True
    for r in rows:   # what a database leak would give an attacker
        assert run(auth.me(authorization=f"Bearer {r['token']}")) == {"authenticated": False}
    run(auth.logout(authorization=f"Bearer {out['token']}"))
    assert not run(db.fetch("SELECT 1 FROM sessions WHERE username=%(u)s", {"u": name}))


@needs_db
def test_raw_token_rows_from_before_are_removed_by_the_schema_step():
    raw = "r" * 43
    run(db.execute("INSERT INTO sessions (token, username, role, expires_at) "
                   "VALUES (%(t)s, 'someone', 'admin', now() + interval '1 hour')", {"t": raw}))
    schema.ensure_schema()
    assert not run(db.fetch("SELECT 1 FROM sessions WHERE token=%(t)s", {"t": raw}))


# ------------------------------------------------------------------ (c) passwords
@needs_db
def test_a_legacy_hash_is_upgraded_at_the_next_sign_in():
    legacy = lambda pw, salt: hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 120_000).hex()  # noqa: E731
    name = _make_user(legacy)
    run(auth.login(auth.LoginIn(username=name, password="a long enough passphrase"), _Req()))
    stored = run(db.fetch_one("SELECT password_hash FROM users WHERE username=%(u)s", {"u": name}))["password_hash"]
    assert auth.hash_params(stored) == ("pbkdf2_sha256", 600_000)
    assert run(auth.login(auth.LoginIn(username=name, password="a long enough passphrase"), _Req()))["token"]


@needs_db
def test_the_user_list_shows_hash_settings_but_never_the_hash():
    name = _make_user(auth._hash)
    row = next(r for r in run(U.list_users()) if r["username"] == name)
    assert "password_hash" not in row
    assert (row["password_hash_alg"], row["password_hash_iterations"]) == ("pbkdf2_sha256", 600_000)
