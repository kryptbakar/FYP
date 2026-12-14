"""Per-agent credentials on the command and hunt channel (app/agent_auth.py).

Before: one fleet-wide token, and the API checked only that a caller held it. The token
from any one host therefore let its holder act as EVERY agent. These tests are written as
the attacks: on the original code each one succeeds.

  * claim another agent's signed containment command (the victim never receives it);
  * report that action "completed", so the console shows containment done;
  * file hunt results under another agent's name.

DB-backed; run against the throwaway database (scripts/test-live.sh api).
"""
from __future__ import annotations

import asyncio
import json
import uuid

import psycopg
import pytest
from fastapi import HTTPException

from app import agent_auth, db, schema
from app.config import settings
from app.routers import hunts as H
from app.routers import response as R

AUTH = "authenticated:session"


def _db_available() -> bool:
    async def probe() -> bool:
        async with await psycopg.AsyncConnection.connect(f"{settings.postgres_dsn} connect_timeout=2") as c:
            async with c.cursor() as cur:
                await cur.execute("SELECT 1")
        return True
    try:
        return asyncio.run(probe())
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _db_available(), reason="no Postgres available")


@pytest.fixture(scope="module", autouse=True)
def _schema():
    if _db_available():
        schema.ensure_schema()


@pytest.fixture()
def fleet(monkeypatch):
    """A victim and a thief, each enrolled with its own credential, plus the fleet token."""
    monkeypatch.setattr(settings, "ingest_agent_token", "fleet-token-" + uuid.uuid4().hex)
    monkeypatch.setattr(settings, "agent_shared_token_allowed", True)
    tag = uuid.uuid4().hex[:6]
    victim, thief = f"victim-{tag}", f"thief-{tag}"
    tokens = {a: asyncio.run(agent_auth.issue(a, "test")) for a in (victim, thief)}
    return {"victim": victim, "thief": thief,
            "bearer": {a: f"Bearer {t}" for a, t in tokens.items()},
            "fleet": f"Bearer {settings.ingest_agent_token}"}


def _approved_action(agent_id: str) -> int:
    row = asyncio.run(db.execute(
        """INSERT INTO response_actions (agent_id, action_type, params, requested_by, nonce)
           VALUES (%(ag)s, 'process_kill', '{"pid": 4242}', 'alice', %(n)s) RETURNING id""",
        {"ag": agent_id, "n": uuid.uuid4().hex}))
    for who in ("bob", "carol"):
        asyncio.run(R.approve(row["id"], R.Approval(), who=who, src=AUTH, role="approver"))
    return row["id"]


def _status(aid: int) -> str:
    return asyncio.run(db.fetch_one("SELECT status FROM response_actions WHERE id=%(i)s", {"i": aid}))["status"]


def _http(coro) -> int:
    try:
        asyncio.run(coro)
        return 200
    except HTTPException as e:
        return e.status_code


# ------------------------------------------------------------- commands ----
def test_an_agent_cannot_claim_another_agents_command(fleet):
    aid = _approved_action(fleet["victim"])
    assert _http(R.poll_commands(fleet["victim"], authorization=fleet["bearer"][fleet["thief"]])) == 403
    assert _status(aid) == "approved", "the command must still be waiting for its real agent"
    got = asyncio.run(R.poll_commands(fleet["victim"], authorization=fleet["bearer"][fleet["victim"]]))
    assert [c["id"] for c in got] == [aid]


def test_the_fleet_token_cannot_act_for_an_enrolled_agent(fleet):
    aid = _approved_action(fleet["victim"])
    assert _http(R.poll_commands(fleet["victim"], authorization=fleet["fleet"])) == 403
    assert _status(aid) == "approved"


def test_an_agent_cannot_report_another_agents_action_done(fleet):
    aid = _approved_action(fleet["victim"])
    asyncio.run(R.poll_commands(fleet["victim"], authorization=fleet["bearer"][fleet["victim"]]))
    done = R.ResultIn(status="completed", output="(nothing ran)")
    for forged in (fleet["bearer"][fleet["thief"]], fleet["fleet"]):
        assert _http(R.command_result(aid, done, authorization=forged)) == 409
    assert _status(aid) == "dispatched", "containment must not show as done"
    assert asyncio.run(R.command_result(aid, done, authorization=fleet["bearer"][fleet["victim"]]))[
        "status"] == "completed"
    actor = asyncio.run(db.fetch_one(
        "SELECT actor FROM action_audit WHERE action_id=%(i)s AND event='completed'", {"i": aid}))
    assert actor["actor"] == f"agent:{fleet['victim']}", "the audit trail names the proven agent"


def test_revoking_locks_the_agent_out_and_does_not_reopen_the_fleet_token(fleet):
    v = fleet["victim"]
    assert asyncio.run(agent_auth.revoke(v))
    assert _http(R.poll_commands(v, authorization=fleet["bearer"][v])) == 401
    assert _http(R.poll_commands(v, authorization=fleet["fleet"])) == 403


def test_rotating_a_credential_invalidates_the_old_one(fleet):
    v = fleet["victim"]
    new = asyncio.run(agent_auth.issue(v, "test"))
    assert _http(R.poll_commands(v, authorization=fleet["bearer"][v])) == 401
    assert _http(R.poll_commands(v, authorization=f"Bearer {new}")) == 200


def test_production_refuses_the_fleet_token_even_for_unenrolled_agents(fleet, monkeypatch):
    monkeypatch.setattr(settings, "agent_shared_token_allowed", None)
    monkeypatch.setattr(settings, "soc_env", "production")
    assert _http(R.poll_commands(f"never-enrolled-{uuid.uuid4().hex[:6]}", authorization=fleet["fleet"])) == 401


def test_unenrolled_agents_keep_working_on_the_fleet_token_outside_production(fleet):
    """Existing deployments do not break on upgrade: they lose this only per agent, on enrolment."""
    legacy = f"legacy-{uuid.uuid4().hex[:6]}"
    aid = _approved_action(legacy)
    assert [c["id"] for c in asyncio.run(R.poll_commands(legacy, authorization=fleet["fleet"]))] == [aid]
    assert asyncio.run(R.command_result(aid, R.ResultIn(status="completed"),
                                        authorization=fleet["fleet"]))["status"] == "completed"


def test_only_a_digest_of_the_token_is_stored(fleet):
    raw = fleet["bearer"][fleet["victim"]].removeprefix("Bearer ")
    row = asyncio.run(db.fetch_one("SELECT token_sha256 FROM agent_credentials WHERE agent_id=%(a)s",
                                   {"a": fleet["victim"]}))
    assert row["token_sha256"] == agent_auth.digest(raw) and raw not in json.dumps(row)


# ---------------------------------------------------------------- hunts ----
def _hunt(target: str) -> int:
    return asyncio.run(db.execute(
        "INSERT INTO hunts (name, artifact, target) VALUES ('t', 'processes', %(t)s) RETURNING id",
        {"t": target}))["id"]


def test_hunt_results_are_filed_under_the_proven_agent_not_the_claimed_one(fleet):
    hid = _hunt("all")
    out = asyncio.run(H.submit_results(hid, H.ResultIn(rows=[{"pid": 1}]),
                                       agent_id=fleet["victim"],          # the lie
                                       authorization=fleet["bearer"][fleet["thief"]]))
    row = asyncio.run(db.fetch_one("SELECT agent_id FROM hunt_results WHERE id=%(i)s", {"i": out["result_id"]}))
    assert row["agent_id"] == fleet["thief"]


def test_an_agent_cannot_answer_a_hunt_addressed_to_someone_else(fleet):
    hid = _hunt(fleet["victim"])
    assert _http(H.submit_results(hid, H.ResultIn(rows=[{"x": 1}]), agent_id=None,
                                  authorization=fleet["bearer"][fleet["thief"]])) == 409
    assert _http(H.submit_results(hid, H.ResultIn(rows=[{"x": 1}]), agent_id=fleet["victim"],
                                  authorization=fleet["fleet"])) == 403
    assert _http(H.poll_hunts(fleet["victim"], authorization=fleet["bearer"][fleet["thief"]])) == 403


def test_a_fleet_hunt_collects_every_agents_results_once(fleet):
    """Review finding: a hunt for 'all' was marked completed on the FIRST result, so every
    other agent got 409 and its rows were lost."""
    hid = _hunt("all")
    for agent in (fleet["victim"], fleet["thief"]):
        assert any(h["id"] == hid for h in asyncio.run(H.poll_hunts(agent, authorization=fleet["bearer"][agent])))
        asyncio.run(H.submit_results(hid, H.ResultIn(rows=[{"pid": 1}]), agent_id=None,
                                     authorization=fleet["bearer"][agent]))
    got = asyncio.run(db.fetch("SELECT agent_id FROM hunt_results WHERE hunt_id=%(h)s", {"h": hid}))
    assert {r["agent_id"] for r in got} == {fleet["victim"], fleet["thief"]}
    # answered once: no longer offered to that agent, and a second submission is refused
    assert not any(h["id"] == hid for h in asyncio.run(
        H.poll_hunts(fleet["victim"], authorization=fleet["bearer"][fleet["victim"]])))
    assert _http(H.submit_results(hid, H.ResultIn(rows=[{"pid": 2}]), agent_id=None,
                                  authorization=fleet["bearer"][fleet["victim"]])) == 409


def test_a_hunt_for_one_agent_completes_when_it_answers(fleet):
    hid = _hunt(fleet["victim"])
    asyncio.run(H.submit_results(hid, H.ResultIn(rows=[{"pid": 1}]), agent_id=None,
                                 authorization=fleet["bearer"][fleet["victim"]]))
    assert asyncio.run(db.fetch_one("SELECT status FROM hunts WHERE id=%(h)s", {"h": hid}))["status"] == "completed"


def test_an_agent_cannot_file_hunt_results_as_another_host(fleet):
    """Review finding: the asset id was taken from the request body, so a compromised but
    enrolled agent could file fabricated rows as dc-01's evidence."""
    first = asyncio.run(H.submit_results(_hunt("all"), H.ResultIn(asset_id="host-thief", rows=[{"x": 1}]),
                                         agent_id=None, authorization=fleet["bearer"][fleet["thief"]]))
    assert first["asset_id"] == "host-thief", "bound to its own host on first use"
    assert _http(H.submit_results(_hunt("all"), H.ResultIn(asset_id="dc-01", rows=[{"x": 1}]),
                                  agent_id=None, authorization=fleet["bearer"][fleet["thief"]])) == 403
    again = asyncio.run(H.submit_results(_hunt("all"), H.ResultIn(rows=[{"x": 1}]), agent_id=None,
                                         authorization=fleet["bearer"][fleet["thief"]]))
    assert again["asset_id"] == "host-thief", "no claim: its bound host"


def test_enrolment_can_bind_the_host_and_rotation_keeps_it():
    agent = f"bound-{uuid.uuid4().hex[:6]}"
    asyncio.run(agent_auth.issue(agent, "test", "web-01"))
    asyncio.run(agent_auth.issue(agent, "test"))                      # rotate without a host
    row = asyncio.run(db.fetch_one("SELECT host_id FROM agent_credentials WHERE agent_id=%(a)s", {"a": agent}))
    assert row["host_id"] == "web-01"


def test_http_credential_management_is_refused_when_auth_is_off(monkeypatch):
    """With auth off, anyone reaching the API could otherwise mint or rotate credentials."""
    from app.routers import agent_credentials as AC
    monkeypatch.setattr(settings, "api_auth_required", False)
    monkeypatch.setattr(settings, "soc_env", "development")
    assert _http(AC.issue("agent-001", who="x")) == 403
    assert _http(AC.listing()) == 403
