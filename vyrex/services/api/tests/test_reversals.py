"""FR-RSP-08: a reversal for each reversible containment, under the two-person rule, linked to
the original action in the audit chain (fit: "the original and reversal actions are linked in
the audit chain"). The agent side is agent/restore.go + isolate.go (Go tests and the real-kernel
scripts/lab/isolate-lab.sh)."""
from __future__ import annotations

import asyncio
import json
import uuid

import psycopg
import pytest
from fastapi import HTTPException

from app import db, schema
from app.config import settings
from app.routers import response as R

run = asyncio.run


def _db_available() -> bool:
    try:
        with psycopg.connect(f"{settings.postgres_dsn} connect_timeout=2") as c:
            c.execute("SELECT 1")
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _db_available(), reason="no Postgres available")


@pytest.fixture(scope="module", autouse=True)
def _schema():
    schema.ensure_schema()


def _incident() -> int:
    return run(db.execute("INSERT INTO incidents (title, created_by) VALUES ('rev', 't') RETURNING id"))["id"]


def _done(kind: str, params: dict, agent: str) -> int:
    """A completed containment action (as if approved, dispatched and reported)."""
    return run(db.execute(
        """INSERT INTO response_actions (agent_id, action_type, params, requested_by, nonce, status)
           VALUES (%(a)s, %(t)s, %(p)s, 'alice', %(n)s, 'completed') RETURNING id""",
        {"a": agent, "t": kind, "p": json.dumps(params), "n": uuid.uuid4().hex}))["id"]


def _request(kind, agent, params):
    return run(R.request_action(_incident(), R.ActionIn(agent_id=agent, action_type=kind, params=params), who="alice"))


def test_a_reversal_copies_its_target_from_the_original_and_links_both_ways():
    agent = f"agent-rev-{uuid.uuid4().hex[:6]}"
    orig = _done("file_quarantine", {"path": "/tmp/payload"}, agent)
    rev = _request("file_restore", agent, {"reverses": orig, "path": "/etc/shadow"})   # path is ignored
    assert rev["params"] == {"reverses": orig, "path": "/tmp/payload"}
    assert rev["status"] == "pending_approval"            # same two-person rule
    linked = run(db.fetch("SELECT action_id, event, record FROM action_audit WHERE action_id IN (%(a)s, %(b)s) "
                          "ORDER BY seq", {"a": orig, "b": rev["id"]}))
    assert any(r["action_id"] == orig and r["event"] == "reversal_requested"
               and r["record"]["detail"]["reversal_id"] == rev["id"] for r in linked)
    assert any(r["action_id"] == rev["id"] and r["record"]["detail"]["params"]["reverses"] == orig for r in linked)


@pytest.mark.parametrize("kind,orig_kind", [("network_release", "network_isolate"), ("user_enable", "user_disable")])
def test_each_reversal_pairs_with_its_own_containment(kind, orig_kind):
    agent = f"agent-rev-{uuid.uuid4().hex[:6]}"
    orig = _done(orig_kind, {"user": "mallory"} if orig_kind == "user_disable" else {}, agent)
    assert _request(kind, agent, {"reverses": orig})["params"]["reverses"] == orig
    wrong = _done("process_kill", {"pid": 1}, agent)
    with pytest.raises(HTTPException) as e:
        _request(kind, agent, {"reverses": wrong})
    assert e.value.status_code == 400


def test_a_reversal_needs_a_completed_original_on_the_same_agent_and_only_one_at_a_time():
    agent = f"agent-rev-{uuid.uuid4().hex[:6]}"
    orig = _done("network_isolate", {}, agent)
    with pytest.raises(HTTPException) as e:
        _request("network_release", "some-other-agent", {"reverses": orig})
    assert e.value.status_code == 400
    _request("network_release", agent, {"reverses": orig})
    with pytest.raises(HTTPException) as e:
        _request("network_release", agent, {"reverses": orig})
    assert e.value.status_code == 409 and "already has reversal" in e.value.detail
    pending = run(db.execute(
        """INSERT INTO response_actions (agent_id, action_type, params, requested_by, nonce)
           VALUES (%(a)s, 'network_isolate', '{}', 'alice', %(n)s) RETURNING id""",
        {"a": agent, "n": uuid.uuid4().hex}))["id"]
    with pytest.raises(HTTPException) as e:
        _request("network_release", agent, {"reverses": pending})
    assert e.value.status_code == 409


def test_a_reversal_without_an_original_is_refused():
    with pytest.raises(HTTPException) as e:
        _request("file_restore", "a", {})
    assert e.value.status_code == 400
