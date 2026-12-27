"""What a person does with an account: password, second factor, leaving. Through the same routes the console uses."""
from __future__ import annotations

import asyncio
import uuid

import pytest
from fastapi import HTTPException

from app import auth_guard, db, mfa, ratelimit, slack
from app.config import settings
from app.routers import auth, users as U
from tests.test_mfa import PW, _db_available, _enrol, _login, _Req, _user, enforced  # noqa: F401

pytestmark = pytest.mark.skipif(not _db_available(), reason="no Postgres available")
run = asyncio.run
AUTH = "authenticated:session"
NEW = "another long passphrase"


def refused(code, f, *a, **k):
    with pytest.raises(HTTPException) as e:
        run(f(*a, **k))
    assert e.value.status_code == code, e.value.detail
    return e.value.detail


def me(token):
    return run(auth.me(authorization=f"Bearer {token}"))


def enroll(name, otp=None):
    out = run(auth.mfa_enroll(auth.MfaEnrollIn(username=name, password=PW, otp=otp), _Req()))
    return out, mfa.base64.b32decode(out["secret"] + "=" * (-len(out["secret"]) % 8))


def confirm(name, secret, shift=0):
    return run(auth.mfa_confirm(auth.MfaConfirmIn(username=name, password=PW, otp=mfa.hotp(secret, mfa.step_at() + shift)), _Req()))


def events(name):
    return [r["event"] for r in run(db.fetch("SELECT event FROM action_audit WHERE record->'detail'->>'username' = %s ORDER BY seq", (name,)))]


def test_an_administrator_gets_in_for_the_first_time_with_nothing_but_the_console(enforced):  # noqa: F811
    """Sign-in said "enrol with POST /auth/mfa/enroll", and no page could: with the second factor on, nobody got in."""
    a = _user("admin")
    assert "enrol" in refused(401, auth.login, auth.LoginIn(username=a, password=PW), _Req())
    out, secret = enroll(a)
    assert len(out["qr"]) == len(out["qr"][0]) >= 21 and out["otpauth_uri"].endswith("period=30")
    refused(401, auth.mfa_confirm, auth.MfaConfirmIn(username=a, password=PW, otp="000000"), _Req())
    confirm(a, secret, -1)
    s = me(_login(a, mfa.hotp(secret, mfa.step_at()))["token"])
    assert (s["user"], s["role"], s["mfa"], s["mfa_enrolled"], s["mfa_required"], s["password_min"]) == (a, "admin", True, True, True, 12)
    assert events(a) == ["mfa_enrolled"]


def test_a_new_phone_needs_the_old_one_and_the_old_one_works_until_then(enforced):  # noqa: F811
    a = _user("approver")
    old = _enrol(a)
    refused(409, auth.mfa_enroll, auth.MfaEnrollIn(username=a, password=PW), _Req())
    refused(401, auth.mfa_enroll, auth.MfaEnrollIn(username=a, password=PW, otp="000000"), _Req())
    code = mfa.hotp(old, mfa.step_at())
    _, new = enroll(a, code)
    refused(401, auth.mfa_enroll, auth.MfaEnrollIn(username=a, password=PW, otp=code), _Req())       # a code works once
    assert _login(a, mfa.hotp(old, mfa.step_at() + 1))["mfa"], "started and not finished: the old phone still opens the door"
    confirm(a, new, -1)
    refused(401, auth.login, auth.LoginIn(username=a, password=PW, otp=mfa.hotp(old, mfa.step_at() + 1)), _Req())
    assert _login(a, mfa.hotp(new, mfa.step_at()))["mfa"]
    refused(409, auth.mfa_confirm, auth.MfaConfirmIn(username=a, password=PW, otp="123456"), _Req())
    assert events(a) == ["mfa_enrolled", "mfa_enrolled"]


def test_the_second_factor_can_be_given_up_only_where_it_is_not_required(enforced, monkeypatch):  # noqa: F811
    a, b = _user("admin"), _user("analyst")
    sa, sb = _enrol(a), _enrol(b)
    assert "needs a second factor" in refused(403, auth.mfa_off, auth.MfaConfirmIn(username=a, password=PW, otp=mfa.hotp(sa, mfa.step_at())), _Req())
    refused(401, auth.mfa_off, auth.MfaConfirmIn(username=b, password=PW, otp="000000"), _Req())
    assert run(auth.mfa_off(auth.MfaConfirmIn(username=b, password=PW, otp=mfa.hotp(sb, mfa.step_at())), _Req()))["mfa"] == "off"
    assert _login(b)["mfa"] is False


def test_a_new_password_is_written_down_and_ends_the_other_sessions():
    a = _user("analyst")
    t = _login(a)["token"]
    refused(400, auth.change_password, auth.PasswordIn(username=a, old_password=PW, new_password="short"), _Req())
    run(auth.change_password(auth.PasswordIn(username=a, old_password=PW, new_password=NEW), _Req()))
    assert me(t) == {"authenticated": False} and events(a) == ["password_changed"]


def test_somebody_who_left_is_out_at_once():
    boss, gone = _user("admin"), _user("approver")
    t = _login(gone)["token"]
    run(db.execute("INSERT INTO slack_people (member, username) VALUES (%s, %s)", (f"U{uuid.uuid4().hex[:8]}", gone)))
    member = run(db.fetch_one("SELECT member FROM slack_people WHERE username = %s", (gone,)))["member"]
    req = type("R", (), {"headers": {"authorization": f"Bearer {t}"}})()
    assert run(auth_guard.resolve_principal(req)).user == gone and run(slack.person(member))["username"] == gone
    assert run(U.disable(gone, who=boss, src=AUTH, role="admin"))["disabled_at"]
    assert run(auth_guard.resolve_principal(req)) is None and me(t) == {"authenticated": False}
    assert run(slack.person(member)) is None, "nor through Slack"
    assert "switched off" in refused(403, auth.login, auth.LoginIn(username=gone, password=PW), _Req())
    refused(401, auth.login, auth.LoginIn(username=gone, password="wrong " + PW), _Req())             # nothing is said without the password
    refused(409, U.request_role, gone, U.RoleRequestIn(role="admin"), who=boss, src=AUTH, role="admin")
    row = next(r for r in run(U.list_users()) if r["username"] == gone)
    assert row["disabled_at"] and row["sessions"] == 0 and "password_hash" not in row
    assert run(U.enable(gone, who=boss, src=AUTH, role="admin"))["role"] == "viewer", "one administrator cannot hand the old role back"
    assert _login(gone)["role"] == "viewer" and events(gone) == ["user_disabled", "user_enabled"]


def test_nobody_locks_themselves_or_the_whole_site_out(monkeypatch):
    a = _user("admin")
    refused(403, U.disable, a, who=a, src=AUTH, role="admin")
    refused(403, U.disable, a, who="x", src=AUTH, role="analyst")
    refused(404, U.disable, "nobody-here", who=a, src=AUTH, role="admin")
    refused(409, U.enable, a, who="x", src=AUTH, role="admin")
    others = [r["username"] for r in run(db.fetch("SELECT username FROM users WHERE role='admin' AND disabled_at IS NULL AND username <> %s", (a,)))]
    try:
        run(db.execute("UPDATE users SET disabled_at = now() WHERE username = ANY(%s)", (others,)))
        assert "last administrator" in refused(409, U.disable, a, who="x", src=AUTH, role="admin")
        assert run(U.role_rules())["enough_admins"] is False
    finally:
        run(db.execute("UPDATE users SET disabled_at = NULL WHERE username = ANY(%s)", (others,)))


def test_the_sign_in_page_names_the_demo_accounts_only_while_they_are_open(monkeypatch):
    kept = run(db.fetch_one("SELECT password_hash, salt FROM users WHERE username='admin'"))
    salt = "ab" * 16
    try:
        for pw, want in (("vyrex", True), (NEW, False)):
            run(db.execute("""INSERT INTO users (username, password_hash, salt, role) VALUES ('admin', %(h)s, %(s)s, 'admin')
                ON CONFLICT (username) DO UPDATE SET password_hash = %(h)s, salt = %(s)s""", {"h": auth._hash(pw, salt), "s": salt}))
            assert run(auth.hint())["demo"] is want
        run(db.execute("UPDATE users SET password_hash = %s WHERE username='admin'", (auth._hash("vyrex", salt),)))
        monkeypatch.setattr(settings, "soc_env", "production")
        assert run(auth.hint())["demo"] is False
    finally:
        if kept:
            run(db.execute("UPDATE users SET password_hash = %s, salt = %s WHERE username='admin'", (kept["password_hash"], kept["salt"])))
        else:
            run(db.execute("DELETE FROM users WHERE username='admin'"))


def test_being_asked_for_a_code_is_not_a_failed_sign_in(enforced):  # noqa: F811
    """Five normal two-step sign-ins from one address used to lock everybody behind it out for 15 minutes."""
    a, new = _user("admin"), _user("approver")
    secret = _enrol(a)
    ratelimit.reset()
    for _ in range(settings.login_max_failures + 2):
        assert "code required" in refused(401, auth.login, auth.LoginIn(username=a, password=PW), _Req())
        assert "enrol" in refused(401, auth.login, auth.LoginIn(username=new, password=PW), _Req())
    assert _login(a, mfa.hotp(secret, mfa.step_at()))["mfa"]
    for _ in range(settings.login_max_failures):
        refused(401, auth.login, auth.LoginIn(username=a, password=PW, otp="000000"), _Req())
    refused(429, auth.login, auth.LoginIn(username=a, password=PW, otp="000000"), _Req())
    ratelimit.reset()
