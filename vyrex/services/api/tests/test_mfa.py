"""FR-SEC-04: TOTP second factor for privileged users.

Fit criterion: an administrator with the right password and no second factor gets 401; an
approval from a session without a second factor is refused. Plus: RFC 6238 test vectors, no
code replay, secrets sealed at rest, and production requires MFA_KEY.
"""
from __future__ import annotations

import asyncio
import os
import uuid

import psycopg
import pytest
from fastapi import HTTPException

from app import db, mfa, schema
from app.config import Settings, settings
from app.routers import auth
from app.routers import response as R

run = asyncio.run
RFC_SECRET = b"12345678901234567890"


# ------------------------------------------------------------------ pure (RFC 6238, SHA-1)
@pytest.mark.parametrize("t,code", [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                                    (1234567890, "89005924"), (2000000000, "69279037"),
                                    (20000000000, "65353130")])
def test_rfc6238_sha1_vectors(t, code):
    assert mfa.hotp(RFC_SECRET, mfa.step_at(t), digits=8) == code


def test_a_code_verifies_once_and_tolerates_one_step_of_skew():
    t = 1_700_000_000
    code = mfa.hotp(RFC_SECRET, mfa.step_at(t))
    step = mfa.verify(RFC_SECRET, code, None, t=t)
    assert step == mfa.step_at(t)
    assert mfa.verify(RFC_SECRET, code, step, t=t) is None                   # replay refused
    assert mfa.verify(RFC_SECRET, code, None, t=t + 30) == step              # one step late: ok
    assert mfa.verify(RFC_SECRET, code, None, t=t + 90) is None              # three steps: no
    assert mfa.verify(RFC_SECRET, "12345", None, t=t) is None and mfa.verify(RFC_SECRET, "abcdef", None, t=t) is None


def test_secrets_are_sealed_with_the_key_and_marked_plain_without(monkeypatch):
    monkeypatch.setattr(settings, "mfa_key", "a-key-held-outside-the-database")
    sealed = mfa.seal(RFC_SECRET)
    assert sealed.startswith("fernet:") and mfa.b32(RFC_SECRET) not in sealed
    assert mfa.unseal(sealed) == RFC_SECRET
    monkeypatch.setattr(settings, "mfa_key", "")
    assert mfa.seal(RFC_SECRET).startswith("plain:") and mfa.unseal(mfa.seal(RFC_SECRET)) == RFC_SECRET
    with pytest.raises(RuntimeError):
        mfa.unseal(sealed)                                                   # key gone: refuse


def test_otpauth_uri_is_what_authenticator_apps_read():
    uri = mfa.otpauth_uri("alice", RFC_SECRET)
    assert uri.startswith("otpauth://totp/VYREX%3Aalice?secret=") and "issuer=VYREX" in uri and "period=30" in uri


def test_production_with_mfa_requires_an_mfa_key():
    strong = "x7Qe-Rk2_pLm9vTz4Wd8"
    base = dict(postgres_password=strong, audit_hmac_key=strong + "a", soc_env="production")
    assert "MFA_KEY" in Settings(**base).insecure_secrets()
    assert "MFA_KEY" not in Settings(**base, mfa_key=strong + "m").insecure_secrets()
    assert "MFA_KEY" not in Settings(**base, mfa_required=False).insecure_secrets()


# ------------------------------------------------------------------ DB-backed flow
def _db_available() -> bool:
    try:
        with psycopg.connect(f"{settings.postgres_dsn} connect_timeout=2") as c:
            c.execute("SELECT 1")
        return True
    except Exception:
        return False


needs_db = pytest.mark.skipif(not _db_available(), reason="no Postgres available")
PW = "a long enough passphrase"


class _Req:
    client = None

    def __init__(self):
        self.headers = {}


@pytest.fixture()
def enforced(monkeypatch):
    schema.ensure_schema()
    monkeypatch.setattr(settings, "mfa_required", True)
    monkeypatch.setattr(settings, "mfa_key", "test-mfa-key-outside-db")


def _user(role: str) -> str:
    name = f"mfa-{role}-{uuid.uuid4().hex[:6]}"
    salt = os.urandom(16).hex()
    run(db.execute("INSERT INTO users (username, password_hash, salt, role) VALUES (%(u)s,%(h)s,%(s)s,%(r)s)",
                   {"u": name, "h": auth._hash(PW, salt), "s": salt, "r": role}))
    return name


def _login(name, otp=None):
    return run(auth.login(auth.LoginIn(username=name, password=PW, otp=otp), _Req()))


def _enrol(name) -> bytes:
    out = run(auth.mfa_enroll(auth.MfaEnrollIn(username=name, password=PW), _Req()))
    secret = mfa.base64.b32decode(out["secret"] + "=" * (-len(out["secret"]) % 8))
    t = mfa.time.time() - 30                               # confirm with the previous step's code
    run(auth.mfa_confirm(auth.MfaConfirmIn(username=name, password=PW,
                                           otp=mfa.hotp(secret, mfa.step_at(t))), _Req()))
    return secret


@needs_db
def test_an_admin_with_the_right_password_and_no_second_factor_gets_401(enforced):
    admin = _user("admin")
    with pytest.raises(HTTPException) as e:
        _login(admin)
    assert e.value.status_code == 401 and "enrol" in e.value.detail


@needs_db
def test_an_enrolled_admin_needs_a_current_code_and_it_works_once(enforced):
    admin = _user("admin")
    secret = _enrol(admin)
    with pytest.raises(HTTPException) as e:
        _login(admin)                                                        # no code
    assert e.value.status_code == 401
    code = mfa.hotp(secret, mfa.step_at())
    out = _login(admin, code)
    assert out["mfa"] is True and out["token"]
    with pytest.raises(HTTPException):
        _login(admin, code)                                                  # replay
    with pytest.raises(HTTPException):
        _login(admin, "000000" if code != "000000" else "111111")            # wrong


@needs_db
def test_an_analyst_still_signs_in_with_a_password(enforced):
    assert _login(_user("analyst"))["mfa"] is False


@needs_db
def test_a_second_factor_cannot_be_replaced_with_only_the_password(enforced):
    admin = _user("admin")
    _enrol(admin)
    with pytest.raises(HTTPException) as e:
        run(auth.mfa_enroll(auth.MfaEnrollIn(username=admin, password=PW), _Req()))
    assert e.value.status_code == 409


@needs_db
def test_the_secret_is_sealed_in_the_database(enforced):
    admin = _user("admin")
    secret = _enrol(admin)
    stored = run(db.fetch_one("SELECT totp_secret FROM users WHERE username=%(u)s", {"u": admin}))["totp_secret"]
    assert stored.startswith("fernet:") and mfa.b32(secret) not in stored


@needs_db
def test_an_approval_from_a_session_without_a_second_factor_is_refused(enforced):
    aid = run(db.execute(
        """INSERT INTO response_actions (agent_id, action_type, params, requested_by, nonce)
           VALUES ('agent-mfa', 'process_kill', '{}', 'alice', %(n)s) RETURNING id""", {"n": uuid.uuid4().hex}))["id"]
    with pytest.raises(HTTPException) as e:
        run(R.approve(aid, R.Approval(), who="bob", src="authenticated:session", role="approver", mfa=False))
    assert e.value.status_code == 403 and "second factor" in e.value.detail
    out = run(R.approve(aid, R.Approval(), who="bob", src="authenticated:session", role="approver", mfa=True))
    assert out["approvals"] == 1
