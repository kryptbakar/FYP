"""Tests for /whoami — it must apply the same identity rules as the auth guard.

It used to believe X-Auth-Request-* headers from ANY caller and map roles by substring,
so `curl -H 'X-Auth-Request-User: x' -H 'X-Auth-Request-Groups: not-an-admin'` displayed
an administrator. These tests used to pin exactly that behaviour.
"""
import asyncio

import pytest

from app.auth_guard import PROXY_SECRET_HEADER
from app.config import settings
from app.routers.identity import whoami

SECRET = "proxy-secret-for-tests"


class _Req:
    def __init__(self, headers):
        self.headers = {k.lower(): v for k, v in headers.items()}


@pytest.fixture(autouse=True)
def _secret(monkeypatch):
    monkeypatch.setattr(settings, "proxy_shared_secret", SECRET)


def _call(proxied=True, **hdr):
    h = {k.replace("_", "-"): v for k, v in hdr.items()}
    if proxied:
        h[PROXY_SECRET_HEADER] = SECRET
    return asyncio.run(whoami(_Req(h)))


def test_unauthenticated_when_no_user():
    r = _call()
    assert r["authenticated"] is False and r["role"] is None


def test_headers_without_the_proxy_secret_are_ignored():
    r = _call(proxied=False, x_auth_request_user="mallory", x_auth_request_groups="soc-admin")
    assert r["authenticated"] is False and r["role"] is None and r["user"] is None


def test_admin_role_from_exact_group():
    r = _call(x_auth_request_user="alice", x_auth_request_groups="soc-admin,platform")
    assert r["authenticated"] is True and r["role"] == "admin" and "soc-admin" in r["roles"]


def test_approver_and_analyst_roles():
    assert _call(x_auth_request_user="bob", x_auth_request_groups="soc-approver")["role"] == "approver"
    assert _call(x_auth_request_user="bob", x_auth_request_groups="soc-analyst")["role"] == "analyst"


def test_substring_groups_grant_nothing():
    r = _call(x_auth_request_user="eve", x_auth_request_groups="not-an-admin")
    assert r["role"] is None and r["authenticated"] is False


def test_forwarded_user_header_is_honoured_with_a_role():
    r = _call(x_forwarded_user="dave", x_auth_request_groups="soc-viewer")
    assert r["authenticated"] is True and r["user"] == "dave" and r["role"] == "viewer"
