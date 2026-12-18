"""FR-SEC-06 (c): no account keeps a password hash below policy just by never signing in.

Fit criterion (c): each password hash records its algorithm and parameters, and none uses
fewer than 600,000 PBKDF2 iterations or a weaker setting. Hashes are upgraded at sign-in
(test_session_storage.py); these tests cover the accounts that never sign in again:
`python -m app.passwords weak-hashes [--force-reset]`, the startup warning, and the way
back (`set-password`).

DB-backed tests run against the throwaway database only, and only ever touch the accounts
they create (`--user`), never the shared test users.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import logging
import os
import uuid

import psycopg
import pytest
from fastapi import HTTPException

from app import db, passwords, schema
from app.config import settings
from app.routers import auth

run = asyncio.run
PW = "a long enough passphrase"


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


def _legacy(pw: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 120_000).hex()


def _weak_100k(pw: str, salt: str) -> str:
    return auth._hash(pw, salt, 100_000)


def _make_user(stored_hash_fn, pw: str = PW) -> str:
    name = f"pwpol-{uuid.uuid4().hex[:6]}"
    salt = os.urandom(16).hex()
    run(db.execute("INSERT INTO users (username, password_hash, salt, role) VALUES (%(u)s,%(h)s,%(s)s,'analyst')",
                   {"u": name, "h": stored_hash_fn(pw, salt), "s": salt}))
    return name


def _stored(name: str) -> str:
    return run(db.fetch_one("SELECT password_hash FROM users WHERE username=%(u)s", {"u": name}))["password_hash"]


# ------------------------------------------------------------------ pure
def test_a_current_hash_meets_policy():
    c = passwords.classify(auth._hash("pw", "00" * 16))
    assert (c["algorithm"], c["iterations"], c["status"]) == ("pbkdf2_sha256", 600_000, "ok")


@pytest.mark.parametrize("stored, alg, iters", [
    ("ab" * 32, "pbkdf2_sha256", 120_000),                       # legacy bare hex
    ("pbkdf2_sha256$100000$" + "cd" * 32, "pbkdf2_sha256", 100_000),
    ("md5$1$" + "ef" * 16, "md5", 1),                            # another algorithm
    ("$2b$12$abcdefghijklmnopqrstuuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012", "unknown", None),  # bcrypt-style
    ("not-a-hash", "unknown", None),
    ("", "unknown", None),
])
def test_weak_legacy_and_unknown_hashes_are_below_policy(stored, alg, iters):
    c = passwords.classify(stored)
    assert c["status"] == "weak" and c["problem"]
    assert (c["algorithm"], c["iterations"]) == (alg, iters)
    # Parameters only: no part of the digest is ever echoed back.
    digest = stored.rsplit("$", 1)[-1]
    if len(digest) > 8:
        assert digest not in str(c)


def test_a_retired_hash_is_reported_as_such_and_never_verifies():
    c = passwords.classify(auth.RESET_MARKER)
    assert c["status"] == "reset"
    assert not auth._check("", "", auth.RESET_MARKER)
    assert not auth._check("anything", "00" * 16, auth.RESET_MARKER)


def test_a_foreign_hash_format_does_not_crash_the_parameter_reader():
    assert auth.hash_params("$2b$12$abcdefghij") == ("unknown", 0)
    assert not auth._check("pw", "00" * 16, "$2b$12$abcdefghij")


def test_the_startup_warning_gives_a_count_and_no_names():
    msg = passwords.warning_message(3, 1)
    assert "3 account(s)" in msg and "1 account(s)" in msg and "weak-hashes" in msg
    assert passwords.warning_message(0, 0) is None


# ------------------------------------------------------------------ DB: listing
@needs_db
def test_weak_hashes_lists_legacy_and_low_iteration_accounts_but_not_current_ones(capsys):
    legacy, low, good = _make_user(_legacy), _make_user(_weak_100k), _make_user(auth._hash)
    found = {a["username"]: a for a in run(passwords.weak_hashes([legacy, low, good]))}
    assert set(found) == {legacy, low}
    assert found[legacy]["iterations"] == 120_000 and found[low]["iterations"] == 100_000

    hashes = [_stored(n) for n in (legacy, low, good)]
    rc = passwords._cli(["weak-hashes", "--user", legacy, "--user", low, "--user", good])
    out = capsys.readouterr()
    assert rc == 1                                      # weak ones exist, nothing was reset
    assert legacy in out.out and low in out.out and good not in out.out
    assert "2 of 3 account(s) below policy" in out.out
    for h in hashes:                                    # never a hash, not even part of one
        assert h.rsplit("$", 1)[-1][:16] not in out.out + out.err
    assert [_stored(n) for n in (legacy, low, good)] == hashes   # listing changes nothing


@needs_db
def test_the_startup_check_logs_the_count_at_warning_level_without_names(caplog):
    name = _make_user(_legacy)
    with caplog.at_level(logging.INFO, logger="api.passwords"):
        n = run(passwords.warn_weak_hashes())
    assert n >= 1
    warnings = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert warnings and "below policy" in warnings[0]
    assert all(name not in m for m in warnings)


# ------------------------------------------------------------------ DB: forced reset
@needs_db
def test_force_reset_retires_the_weak_hash_and_sign_in_says_what_to_do(capsys):
    name = _make_user(_legacy)
    weak_digest = _stored(name)
    out = run(auth.login(auth.LoginIn(username=name, password=PW), _Req()))   # a live session...
    # ...that upgraded the hash; make it weak again to model an account that never signs in.
    run(db.execute("UPDATE users SET password_hash=%(h)s WHERE username=%(u)s", {"h": weak_digest, "u": name}))

    rc = passwords._cli(["weak-hashes", "--force-reset", "--user", name])
    printed = capsys.readouterr()
    assert rc == 0 and f"retired 1 hash(es): {name}" in printed.out
    assert weak_digest not in printed.out + printed.err

    assert _stored(name) == auth.RESET_MARKER                      # the crackable digest is gone
    assert run(auth.me(authorization=f"Bearer {out['token']}")) == {"authenticated": False}
    with pytest.raises(HTTPException) as e:                        # even with the right password
        run(auth.login(auth.LoginIn(username=name, password=PW), _Req()))
    assert e.value.status_code == 403 and "administrator" in e.value.detail
    with pytest.raises(HTTPException) as e:                        # no self-service way round it
        run(auth.change_password(auth.PasswordIn(username=name, old_password=PW,
                                                 new_password="another long passphrase"), _Req()))
    assert e.value.status_code == 403

    rec = run(db.fetch_one("SELECT record FROM action_audit WHERE event='password_reset_forced' "
                           "AND record->'detail'->>'username' = %(u)s ORDER BY seq DESC LIMIT 1", {"u": name}))
    assert rec and rec["record"]["detail"]["iterations"] == 120_000
    assert weak_digest not in str(rec["record"])
    # A retired account is no longer "weak": listing again finds nothing to do.
    assert run(passwords.weak_hashes([name])) == []


@needs_db
def test_force_reset_leaves_alone_an_account_upgraded_by_a_sign_in_meanwhile():
    name = _make_user(_legacy)
    listed = run(passwords.weak_hashes([name]))
    assert [a["username"] for a in listed] == [name]
    run(auth.login(auth.LoginIn(username=name, password=PW), _Req()))        # upgrades to 600k
    assert run(passwords.force_reset([name])) == []
    assert auth.hash_params(_stored(name)) == ("pbkdf2_sha256", 600_000)
    assert run(auth.login(auth.LoginIn(username=name, password=PW), _Req()))["token"]


@needs_db
def test_an_administrator_sets_a_new_password_after_a_forced_reset(monkeypatch, capsys):
    name = _make_user(_weak_100k)
    assert run(passwords.force_reset([name])) == [name]
    new = "a brand new long passphrase"
    monkeypatch.setattr("sys.stdin", io.StringIO(new + "\n"))
    assert passwords._cli(["set-password", name]) == 0
    assert new not in capsys.readouterr().err
    assert auth.hash_params(_stored(name)) == ("pbkdf2_sha256", 600_000)
    assert run(auth.login(auth.LoginIn(username=name, password=new), _Req()))["token"]
    assert run(db.fetch_one("SELECT 1 FROM action_audit WHERE event='password_set' "
                            "AND record->'detail'->>'username' = %(u)s", {"u": name}))


@needs_db
def test_set_password_refuses_a_short_or_demo_password(monkeypatch):
    name = _make_user(auth._hash)
    before = _stored(name)
    for bad in ("short", "vyrex"):
        monkeypatch.setattr("sys.stdin", io.StringIO(bad + "\n"))
        assert passwords._cli(["set-password", name]) == 2
    assert _stored(name) == before


def _race(monkeypatch, starts: str, action):
    """Run `action` (an admin's change) once, just before the first statement starting with
    `starts`: the moment between a sign-in's password check and its write."""
    real, fired = db.execute, []

    async def racing(q, p=()):
        if not fired and q.lstrip().startswith(starts):
            fired.append(q)
            await action()
        return await real(q, p)
    monkeypatch.setattr(db, "execute", racing)
    return fired


def _sessions(name: str) -> int:
    return run(db.fetch_one("SELECT count(*) AS n FROM sessions WHERE username=%(u)s", {"u": name}))["n"]


@needs_db
def test_a_forced_reset_during_a_weak_hash_sign_in_is_not_undone(monkeypatch):
    """Review 2026-12-19: the sign-in verified the old password, then its unconditional hash
    upgrade overwrote the retirement marker and opened a session."""
    name = _make_user(_legacy)
    fired = _race(monkeypatch, "UPDATE users SET password_hash", lambda: passwords.force_reset([name]))
    with pytest.raises(HTTPException) as e:
        run(auth.login(auth.LoginIn(username=name, password=PW), _Req()))
    assert fired and e.value.status_code == 401
    assert _stored(name) == auth.RESET_MARKER and _sessions(name) == 0


@needs_db
def test_a_password_set_during_sign_in_wins_and_no_session_is_opened(monkeypatch):
    name = f"pwpol-{uuid.uuid4().hex[:6]}"
    salt = os.urandom(16).hex()
    run(db.execute("INSERT INTO users (username, password_hash, salt, role) VALUES (%(u)s,%(h)s,%(s)s,'analyst')",
                   {"u": name, "h": auth._hash(PW, salt), "s": salt}))
    new_salt = os.urandom(16).hex()
    new_hash = auth._hash("the administrator's new passphrase", new_salt)

    async def admin_sets_password():
        async with db.transaction() as conn:
            await db.tx_execute(conn, "UPDATE users SET password_hash=%(h)s, salt=%(s)s WHERE username=%(u)s",
                                {"h": new_hash, "s": new_salt, "u": name})
            await db.tx_execute(conn, "DELETE FROM sessions WHERE username=%(u)s", {"u": name})
    fired = _race(monkeypatch, "INSERT INTO sessions", admin_sets_password)
    with pytest.raises(HTTPException) as e:
        run(auth.login(auth.LoginIn(username=name, password=PW), _Req()))
    assert fired and e.value.status_code == 401
    assert _stored(name) == new_hash and _sessions(name) == 0
