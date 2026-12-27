"""n8n has its own identity at VYREX: it can do its job, and it can never decide.

Found 2026-12-27: no workflow signed in, so with sign-in on (always, in production) every one of
their calls was refused, and the automation had only ever worked in the open demonstration.
"""
from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

import pytest
from starlette.requests import Request

from app import auth_guard
from app.auth_guard import Principal, authorize
from app.config import settings

N8N = Principal("n8n", "automation", "service")
FLOWS = Path(__file__).resolve().parents[3] / "deploy/n8n/workflows"


def request(token: str | None) -> Request:
    return Request({"type": "http", "method": "GET", "path": "/", "headers": [(b"authorization", f"Bearer {token}".encode())] if token else []})


def test_the_token_is_the_identity_and_blank_is_nobody(monkeypatch):
    monkeypatch.setattr(settings, "automation_token", "a" * 43)

    async def none(*a, **k):
        return None
    monkeypatch.setattr(auth_guard.db, "fetch_one", none)
    who = asyncio.run(auth_guard.resolve_principal(request("a" * 43)))
    assert (who.user, who.role, who.source) == ("n8n", "automation", "service")
    assert asyncio.run(auth_guard.resolve_principal(request("a" * 42))) is None
    monkeypatch.setattr(settings, "automation_token", "")
    assert asyncio.run(auth_guard.resolve_principal(request(None))) is None and asyncio.run(auth_guard.resolve_principal(request(""))) is None


@pytest.mark.parametrize("method,path", [
    ("POST", "/actions/4/approve"), ("POST", "/actions/4/reject"), ("PUT", "/defense/policy"), ("POST", "/defense/stop"),
    ("POST", "/defense/policy/requests/1/confirm"), ("POST", "/defense/actions/4/undo"), ("POST", "/defense/requests"),
    ("POST", "/users"), ("POST", "/agents"), ("GET", "/users"), ("GET", "/agents"), ("POST", "/role-requests/3/approve"),
    ("PATCH", "/findings/4"), ("PATCH", "/assets/web-01"), ("DELETE", "/watchlist/3"), ("POST", "/alert-channels"),
    ("POST", "/investigations/x/review"), ("POST", "/incidents/4/actions/9/approve"), ("POST", "/scans"),
])
def test_what_a_workflow_can_never_do(method, path):
    ok, status, why = authorize(N8N, method, path)
    assert not ok and status == 403, f"{method} {path}: {why}"


@pytest.mark.skipif(not FLOWS.is_dir(), reason="not run from the repository")
def test_every_shipped_workflow_signs_in_and_may_do_what_it_does():
    calls = 0
    for f in sorted(FLOWS.glob("*.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        for w in d if isinstance(d, list) else [d]:
            for n in w["nodes"]:
                p = n.get("parameters", {})
                url = p.get("url")
                if not (isinstance(url, str) and "VYREX_API" in url):
                    continue
                calls += 1
                sent = {h["name"]: h["value"] for h in p.get("headerParameters", {}).get("parameters", [])} if p.get("sendHeaders") else {}
                assert "$env.VYREX_TOKEN" in sent.get("Authorization", ""), f"{f.name}: {n['name']} does not sign in"
                path = re.sub(r"\{\{.*?\}\}|\{\w+\}", "7", url.split("}}", 1)[1]).split("?")[0]
                ok, _, why = authorize(N8N, p.get("method", "GET").upper(), path)
                assert ok or auth_guard.is_public(path), f"{f.name}: {n['name']}: {p.get('method', 'GET')} {path}: {why}"
    assert calls > 100
