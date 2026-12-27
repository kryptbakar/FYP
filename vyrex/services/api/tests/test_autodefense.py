"""The autonomous-defense engine (app/autodefense.py), its endpoints and the agents' side of them.

The first half is pure: what a finding calls for. The rest needs Postgres and skips without it; run it
against a throwaway database. The agent is played by the test through the real agent routes, and the
signatures are checked with the real key. The other half of the contract, the Go agent itself, is
tested in agent/defend_test.go and end to end in test_autodefense_agent.py.
"""
from __future__ import annotations

import asyncio
import base64
import json
import time
import uuid
from datetime import datetime, timedelta, timezone

import psycopg
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fastapi import HTTPException

from app import autodefense as E
from app import db, schema, signing, timed
from app.config import settings
from app.routers import defense as D
from app.routers import response as R

AUTH = "authenticated:session"
TOKEN = "test-fleet-token-for-defense"


def go(coro):
    return asyncio.run(coro)


def _db_available() -> bool:
    try:
        with psycopg.connect(f"{settings.postgres_dsn} connect_timeout=2"):
            return True
    except Exception:  # noqa: BLE001
        return False


needs_db = pytest.mark.skipif(not _db_available(), reason="no Postgres available")


def iso(seconds_ago: float = 0) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).isoformat()


# ----------------------------------------------------------------- what does a finding call for? ---
ACTOR = {"session": 7, "login_user": "eve", "login_ip": "10.9.8.7", "path": "/srv/backup/passwords.txt"}


def f(**kw):
    ev = {"rule_file": "vyrex/linux/decoy_touched.yml", "actor": dict(ACTOR), "agent_id": "a-1", "last_event_at": iso(1)} | kw.pop("ev", {})
    return {"id": 1, "asset_id": "h-1", "rule_id": "sigma.x", "title": "t", "severity": "CRITICAL", "source_tool": "sigma", "triage_status": "open",
            "evidence": ev} | kw


def steps(finding):
    j = E.judge(finding)
    return [(s.action, s.target) for s in j.steps] if j else None


SHA = "a" * 64


@pytest.mark.parametrize("finding, want", [
    (f(), [("session_pause", "eve (session 7)"), ("ip_block", "10.9.8.7")]),
    (f(ev={"rule_file": "vyrex/linux/evade_sensor_tamper.yml"}, severity="HIGH"), [("session_pause", "eve (session 7)"), ("ip_block", "10.9.8.7")]),
    (f(rule_id="auth.password_guessing", source_tool="agent", severity="HIGH", ev={"rule_file": None, "remote_ip": "10.1.1.1", "actor": None}), [("ip_block", "10.1.1.1")]),
    (f(rule_id="auth.password_guessing", ev={"rule_file": None, "remote_ip": "10.1.1.1", "got_in": True}), [("session_pause", "eve (session 7)"), ("ip_block", "10.1.1.1")]),
    (f(source_tool="misp", severity="HIGH", ev={"rule_file": None, "remote_ip": "203.0.113.9"}), [("ip_block", "203.0.113.9")]),
    (f(source_tool="misp", ev={"rule_file": None, "remote_ip": "203.0.113.9"}), [("ip_block", "203.0.113.9"), ("network_isolate", "the whole host")]),
    (f(ev={"rule_file": "vyrex/yara_match.yml", "actor": {"path": "/tmp/x"}}), [("file_quarantine", "/tmp/x")]),
    (f(severity="MEDIUM", ev={"rule_file": "vyrex/fim_sudoers.yml", "actor": {"path": "/etc/sudoers", "sha256": SHA}}), [("file_rollback", "/etc/sudoers")]),
    (f(severity="MEDIUM", ev={"rule_file": "vyrex/fim_pam.yml", "actor": {"path": "/etc/pam.d/su", "change": "deleted"}}), [("file_rollback", "/etc/pam.d/su")]),
    (f(ev={"rule_file": "sigmahq/other.yml"}), [("session_pause", "eve (session 7)")]),
    # A service, a console login and a missing user leave less, or nothing, to act on.
    (f(ev={"actor": {"path": "/x", "session": 4294967295, "login_user": "eve"}}), []),
    (f(ev={"actor": {"session": 7, "login_user": "eve"}}), [("session_pause", "eve (session 7)")]),
    (f(ev={"actor": {"session": 7, "login_ip": "10.9.8.7"}}), [("ip_block", "10.9.8.7")]),
    # Not exact, not about a file with a good copy, or already dealt with.
    (f(triage_status="false_positive"), None),
    (f(ev={"rule_file": "vyrex/fim_sudoers.yml", "actor": {"path": "/home/x/notes", "sha256": SHA}}), None),
    (f(ev={"rule_file": "vyrex/fim_sudoers.yml", "actor": {"path": "/etc/sudoers.d/../shadow", "sha256": SHA}}), None),
    (f(ev={"rule_file": "vyrex/fim_sudoers.yml", "actor": {"path": "/etc/sudoers", "sha256": "?"}}), None),
    # A weakness is not an attack: nobody in particular to stop, whatever the score.
    (f(source_tool="trivy", rule_id="CVE-2021-44228", ev={"rule_file": None, "actor": None}) | {"risk_score": 99, "kev": True}, None),
    # A drill names the documentation network and nothing else.
    (f(rule_id=E.DRILL_RULE, triage_status="resolved", ev={"remote_ip": "192.0.2.9"}), [("ip_block", "192.0.2.9")]),
    (f(rule_id=E.DRILL_RULE, ev={"remote_ip": "10.0.0.9"}), None),
])
def test_judge(finding, want):
    assert steps(finding) == want


@pytest.mark.parametrize("bad", ["", None, "10.0.0.1; reboot", "0.0.0.0", "127.0.0.1", "::1", "::ffff:127.0.0.1", "169.254.1.1", "224.0.0.1", "10.0.0.0/8", ["10.0.0.1"], 5])
def test_an_address_that_is_not_one_ordinary_host_is_never_blocked(bad):
    assert ("ip_block", bad) not in (steps(f(ev={"actor": {"login_ip": bad}})) or [])
    assert steps(f(ev={"actor": {"login_ip": bad}})) == []


@pytest.mark.parametrize("bad", [None, "7", True, -1, 0, 1.5, 4294967295, [7]])
def test_a_session_that_is_not_one_login_is_never_frozen(bad):
    assert steps(f(ev={"actor": {"session": bad, "login_user": "eve"}})) == []


def test_the_engine_can_only_ever_do_alone_what_undoes_itself():
    assert set().union(*E.LEVELS.values()) == set(timed.TIMED)
    assert not R.WITHOUT_QUORUM & (R.DESTRUCTIVE | set(R.REVERSALS) | {"file_rollback", "baseline_accept", "reflex_arm"} | R.KEY_LIFECYCLE)


@pytest.mark.parametrize("action, params, text", [
    ("ip_block", {}, "address"), ("ip_block", {"address": "10.0.0.1", "minutes": 0}, "minutes"), ("ip_block", {"address": "10.0.0.1", "minutes": 1441}, "minutes"),
    ("ip_block", {"address": "10.0.0.1", "minutes": True}, "minutes"), ("session_pause", {"session": 7}, "user"), ("session_pause", {"user": "eve"}, "session"),
    ("file_rollback", {"path": "etc/passwd", "bad_sha256": SHA}, "path"), ("file_rollback", {"path": "/a/../b", "bad_sha256": SHA}, "path"),
    ("file_rollback", {"path": "/etc/sudoers"}, "bad_sha256"), ("reflex_arm", {"trigger": "any", "do": ["ip_block"]}, "trigger"),
    ("reflex_arm", {"trigger": "decoy_touched", "do": ["process_kill"]}, "cannot be undone"), ("reflex_arm", {"trigger": "decoy_touched", "do": []}, "do"),
    ("reflex_arm", {"trigger": "decoy_touched", "do": ["ip_block"], "minutes": 61}, "minutes"), ("reflex_arm", {"trigger": "decoy_touched", "do": ["ip_block"], "days": 32}, "days"),
])
def test_requests_with_wrong_parameters_are_refused(action, params, text):
    with pytest.raises(HTTPException) as e:
        timed.check_params(action, params)
    assert e.value.status_code == 400 and text in e.value.detail


def test_only_checked_parameters_are_signed():
    p = timed.check_params("ip_block", {"address": " ::ffff:10.0.0.1 ", "minutes": 5, "sneaky": "x", "reason": "because"})
    assert p == {"address": "10.0.0.1", "minutes": 5, "reason": "because"}
    o = timed.check_params("reflex_arm", {"trigger": "decoy_touched", "do": ["ip_block", "session_pause"], "until": "2099-01-01T00:00:00Z"})
    assert o["do"] == ["session_pause", "ip_block"] and datetime.fromisoformat(o["until"]) < datetime.now(timezone.utc) + timedelta(days=8)


# --------------------------------------------------------------------------- with a database -----
_COLS = {"asset_id": "text", "domain": "text", "rule_id": "text", "title": "text", "severity": "text", "source_tool": "text", "evidence": "jsonb",
         "raw_ref": "text", "fingerprint": "text", "triage_status": "text DEFAULT 'open'", "first_seen": "timestamptz DEFAULT now()",
         "last_seen": "timestamptz DEFAULT now()", "risk_score": "numeric", "kev": "boolean DEFAULT false"}


def q(sql, p=None):
    return go(db.fetch(sql, p or {}))


def x(sql, p=None):
    return go(db.execute(sql, p or {}))


@pytest.fixture()
def site(monkeypatch, tmp_path):
    """A site with a signing key, a second-hand database made clean, and nobody's level set."""
    if not _db_available():
        pytest.skip("no Postgres available")
    schema.ensure_schema()
    x("CREATE TABLE IF NOT EXISTS findings (id bigserial PRIMARY KEY)")
    for c, t in _COLS.items():
        x(f"ALTER TABLE findings ADD COLUMN IF NOT EXISTS {c} {t}")
    for sql in ("DELETE FROM findings WHERE title LIKE 'autodefense test%%'", "DELETE FROM defense_decisions", "DELETE FROM defense_drills",
                "DELETE FROM defense_level_requests", "DELETE FROM heartbeats", "DELETE FROM agent_clock", "DELETE FROM notifications WHERE ref_type = 'defense'",
                "DELETE FROM response_actions WHERE origin <> 'person' OR action_type IN ('ip_block','session_pause','reflex_arm','drill','ip_unblock','session_resume','reflex_disarm','file_rollback')",
                "UPDATE defense_policy SET level='advisory', updated_by=NULL, confirmed_by=NULL, lapses_at=NULL, stopped_at=NULL, stopped_by=NULL, stop_reason=NULL"):
        x(sql)
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "command.key"
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    monkeypatch.setattr(signing, "KEY_PATH", str(path))
    monkeypatch.setattr(settings, "ingest_agent_token", TOKEN)
    monkeypatch.setattr(settings, "defense_interval_s", 2)
    return Site(key.public_key())


class Site:
    def __init__(self, pub: Ed25519PublicKey):
        self.pub, self.tag = pub, uuid.uuid4().hex[:6]
        self.agent = f"agent-{self.tag}"

    def finding(self, seconds_ago=1.0, agent=None, **kw) -> int:
        base = f(**kw)
        agent = agent or self.agent
        ev = base["evidence"] | {"agent_id": agent, "last_event_at": base["evidence"]["last_event_at"] if "last_event_at" in kw.get("ev", {}) else iso(seconds_ago)}
        host = f"host-{agent}"
        if q("SELECT 1 FROM information_schema.tables WHERE table_name='assets'"):
            x("INSERT INTO assets (host_id, hostname, last_seen) VALUES (%(h)s, %(h)s, now()) ON CONFLICT (host_id) DO NOTHING", {"h": host})
        return x("""INSERT INTO findings (asset_id, domain, rule_id, title, severity, source_tool, evidence, raw_ref, fingerprint, triage_status)
                    VALUES (%(h)s, 'endpoint', %(r)s, %(t)s, %(s)s, %(so)s, %(e)s, %(raw)s, %(fp)s, %(ts)s) RETURNING id""",
                 {"h": host, "r": base["rule_id"], "t": f"autodefense test {uuid.uuid4().hex[:6]}", "s": base["severity"], "so": base["source_tool"],
                  "e": json.dumps(ev), "raw": str(ev.get("drill_id") or ""), "fp": uuid.uuid4().hex, "ts": base["triage_status"]})["id"]

    def level(self, level: str) -> None:
        r = go(D.set_policy(D.PolicyIn(level=level), who="ann", src=AUTH, role="admin"))
        go(D.confirm_level(r["pending"]["id"], who="ben", src=AUTH, role="admin"))

    def run(self) -> dict:
        return go(E.run_pass())

    def poll(self, agent=None) -> list[dict]:
        """What the agent gets, with every signature checked against the server's public key."""
        out = []
        for c in go(R.poll_commands(agent or self.agent, f"Bearer {TOKEN}", iso())):
            self.pub.verify(base64.b64decode(c["signature"]), c["signed_payload"].encode())
            p = json.loads(c["signed_payload"])
            assert p["agent_id"] == (agent or self.agent) and p["action_id"] == c["id"]
            out.append(p)
        return out

    def serve(self, ok=True, agent=None, output="done") -> list[dict]:
        cmds = self.poll(agent)
        for p in cmds:
            go(R.command_result(p["action_id"], R.ResultIn(status="completed" if ok else "failed", output=output), f"Bearer {TOKEN}"))
        return cmds


def actions(agent, **kw):
    rows = q("SELECT * FROM response_actions WHERE agent_id=%(a)s ORDER BY id", {"a": agent})
    return [r for r in rows if all(r[k] == v for k, v in kw.items())]


def last(agent):
    return q("SELECT * FROM defense_decisions WHERE agent_id=%(a)s ORDER BY id DESC LIMIT 1", {"a": agent})[0]


def test_at_advisory_it_only_asks_and_asks_once(site):
    site.finding()
    assert site.run()["two_person_queued"] == 2 and site.poll() == []
    assert {(a["action_type"], a["status"], a["requested_by"], a["origin"]) for a in actions(site.agent)} == {
        ("ip_block", "pending_approval", E.ENGINE, "asked"), ("session_pause", "pending_approval", E.ENGINE, "asked")}
    assert "only asks" in last(site.agent)["reason"]
    assert site.run()["two_person_queued"] == 0
    # Two people can still say yes, and then it goes out like any request.
    aid = actions(site.agent, action_type="ip_block")[0]["id"]
    for who in ("bob", "carol"):
        go(R.approve(aid, None, who=who, src=AUTH, role="approver"))
    assert [p["action_type"] for p in site.serve()] == ["ip_block"]
    assert timed.state_of(actions(site.agent, action_type="ip_block")[0]) == "in force"


def test_a_higher_level_takes_two_people_and_lapses(site):
    ask = go(D.set_policy(D.PolicyIn(level="full", hours=2), who="ann", src=AUTH, role="admin"))
    assert ask["level"] == "advisory" and "nothing has changed yet" in ask["note"]
    with pytest.raises(HTTPException) as e:
        go(D.confirm_level(ask["pending"]["id"], who="ann", src=AUTH, role="admin"))
    assert e.value.status_code == 403
    now = go(D.confirm_level(ask["pending"]["id"], who="bob", src=AUTH, role="approver"))
    assert now["level"] == "full" and now["pending"] is None and timedelta(hours=1) < now["lapses_at"] - datetime.now(timezone.utc) < timedelta(hours=2, seconds=5)
    with pytest.raises(HTTPException) as e:
        go(D.confirm_level(ask["pending"]["id"], who="carol", src=AUTH, role="approver"))
    assert e.value.status_code == 409
    # Down a step: one person, at once, and no longer than before. Then time runs out.
    down = go(D.set_policy(D.PolicyIn(level="reversible"), who="bob", src=AUTH, role="admin"))
    assert down["level"] == "reversible" and down["lapses_at"] == now["lapses_at"]
    x("UPDATE defense_policy SET lapses_at = now() - interval '1 second'")
    p = go(E.policy())
    assert p["level"] == "advisory" and "lapsed" in p["why_advisory"]


def test_a_level_from_before_two_people_were_needed_does_not_count(site):
    x("UPDATE defense_policy SET level='full', updated_by='someone'")
    assert go(E.policy())["level"] == "advisory"
    site.finding()
    assert site.run()["autonomous"] == 0


def test_a_request_nobody_confirmed_in_time_is_closed(site):
    r = go(D.set_policy(D.PolicyIn(level="full"), who="ann", src=AUTH, role="admin"))
    x("UPDATE defense_level_requests SET created_at = now() - interval '61 minutes'")
    with pytest.raises(HTTPException) as e:
        go(D.confirm_level(r["pending"]["id"], who="bob", src=AUTH, role="approver"))
    assert e.value.status_code == 409 and go(E.policy())["pending"] is None


def test_a_password_alone_changes_nothing_where_a_second_factor_is_required(site, monkeypatch):
    monkeypatch.setattr(settings, "mfa_required", True)
    for call in (D.set_policy(D.PolicyIn(level="full"), who="ann", src=AUTH, role="admin", mfa=False), D.undo(1, who="ann", src=AUTH, role="admin", mfa=False)):
        with pytest.raises(HTTPException) as e:
            go(call)
        assert e.value.status_code == 403
    assert go(D.stop(D.StopIn(), who="ann", src=AUTH))["stopped"]       # but anyone allowed here can stop it


def test_reversible_blocks_alone_and_claims_nothing_before_the_agent_does(site):
    site.level("reversible")
    fid = site.finding(seconds_ago=3)
    out = site.run()
    assert (out["autonomous"], out["two_person_queued"]) == (1, 1)            # the block; freezing is asked for
    d = q("SELECT * FROM defense_decisions WHERE finding_id=%(i)s AND mode='autonomous'", {"i": fid})[0]
    assert d["executed"] is False and d["latency_ms"] is None and d["trigger"] == "decoy_touched"
    assert not [r for r in go(D.in_force()) if r["agent_id"] == site.agent]
    sent = site.poll()
    assert [(p["action_type"], p["params"]["address"], p["params"]["minutes"]) for p in sent] == [("ip_block", "10.9.8.7", settings.defense_block_minutes)]
    assert next(r for r in go(D.decisions()) if r["id"] == d["id"])["state"] == "sent, no answer yet"
    go(R.command_result(sent[0]["action_id"], R.ResultIn(status="completed", output="blocked"), f"Bearer {TOKEN}"))
    d = q("SELECT * FROM defense_decisions WHERE id=%(i)s", {"i": d["id"]})[0]
    assert d["executed"] and 3000 <= d["latency_ms"] < 20000
    live = [r for r in go(D.in_force()) if r["agent_id"] == site.agent]
    assert [(r["state"], r["target"]) for r in live] == [("in force", "10.9.8.7")]
    a = actions(site.agent, action_type="ip_block")[0]
    assert a["approvals"][0]["approver"] == "autonomy-policy" and a["approvals"][0]["agreed_by"] == ["ann", "ben"]
    assert abs((a["ends_at"] - a["completed_at"]).total_seconds() - settings.defense_block_minutes * 60) < 1
    assert [r["event"] for r in q("SELECT event FROM action_audit WHERE action_id=%(i)s ORDER BY seq", {"i": a["id"]})] == ["requested", "signed", "dispatched", "completed"]


def test_an_agent_that_refuses_is_not_counted_as_contained(site):
    site.level("full")
    site.finding()
    site.run()
    site.serve(ok=False, output="10.9.8.7 is this host's default gateway: refused")
    assert not any(d["executed"] for d in q("SELECT executed FROM defense_decisions")) and go(D.stats())["sentinel"]["auto_executed"] == 0
    told = q("SELECT title, body FROM notifications WHERE dedup_key LIKE 'defense:failed:%%'")
    assert len(told) == 2 and "default gateway" in told[0]["body"]


def test_full_freezes_the_session_before_it_blocks(site):
    site.level("full")
    site.finding()
    assert site.run()["autonomous"] == 2
    assert [p["action_type"] for p in site.serve()] == ["session_pause", "ip_block"]


def test_a_wrong_entry_in_the_list_of_levels_still_does_not_let_it_act(site, monkeypatch):
    """Three separate locks hold this rule (guard, LEVELS, issue_signed). This is the first one alone."""
    monkeypatch.setitem(E.LEVELS, "full", {"ip_block", "session_pause", "file_quarantine", "network_isolate"})
    site.level("full")
    site.finding(ev={"rule_file": "vyrex/yara_match.yml", "actor": {"path": "/tmp/x"}})
    assert site.run()["two_person_queued"] == 1 and site.poll() == []
    assert "two people always decide" in last(site.agent)["reason"]


def test_nothing_that_cannot_undo_itself_is_ever_signed_without_two_people(site):
    site.level("full")
    site.finding(ev={"rule_file": "vyrex/yara_match.yml", "actor": {"path": "/tmp/x"}})
    site.finding(severity="MEDIUM", ev={"rule_file": "vyrex/fim_sudoers.yml", "actor": {"path": "/etc/sudoers", "sha256": SHA}})
    site.finding(source_tool="misp", ev={"rule_file": None, "remote_ip": "203.0.113.9"})
    out = site.run()
    assert (out["autonomous"], out["two_person_queued"]) == (1, 3) and [p["action_type"] for p in site.poll()] == ["ip_block"]

    async def force(kind):
        async with db.transaction() as conn:
            await R.issue_signed(conn, site.agent, kind, {}, "x", origin="engine", approval={}, why={})
    for kind in sorted(R.KNOWN - set(timed.TIMED)):
        with pytest.raises(ValueError):
            go(force(kind))


def test_two_engines_at_once_act_once(site):
    site.level("full")
    site.finding()

    async def many():
        return await asyncio.gather(*[E.run_pass() for _ in range(6)])
    assert sum(r["autonomous"] for r in go(many())) == 2 and len(actions(site.agent)) == 2


def test_what_happened_before_the_freeze_is_not_a_new_reason_when_it_ends(site):
    site.level("full")
    site.finding(seconds_ago=600)
    site.run()
    site.serve()
    site.finding(seconds_ago=300)              # reported late: also before the freeze took hold
    x("UPDATE response_actions SET ended_at = now(), ended_how='expired', ends_at = now() WHERE agent_id=%(a)s", {"a": site.agent})
    assert site.run()["autonomous"] == 0
    site.finding(seconds_ago=-0.5)             # and this is new
    time.sleep(0.6)
    assert site.run()["autonomous"] == 2
    minutes = [a["params"]["minutes"] for a in actions(site.agent, action_type="ip_block")]
    assert minutes == [settings.defense_block_minutes, settings.defense_block_minutes * 2]     # it came back


def _blocked_by(site, why, *, asked=True, **kw):
    site.finding(ev={"rule_file": None, "remote_ip": kw.pop("ip", "10.1.1.1"), "actor": None, "connections": 9}, rule_id="auth.password_guessing",
                 source_tool="agent", severity="HIGH", **kw)
    out = site.run()
    assert out["autonomous"] == 0 and out["two_person_queued" if asked else "held"] == 1, out
    assert why in last(kw.get("agent") or site.agent)["reason"]


def test_an_old_event_is_not_acted_on_alone(site):
    site.level("full")
    _blocked_by(site, "too late to act without asking", seconds_ago=1200)


def test_protected_hosts_are_asked_about(site, monkeypatch):
    site.level("full")
    monkeypatch.setattr(settings, "defense_protected_hosts", f"other, {site.agent}")
    _blocked_by(site, "people decide")


@pytest.mark.parametrize("listed", ["10.1.1.1", "10.1.0.0/16", "nonsense, 10.1.1.0/24"])
def test_never_block_addresses_are_not_even_asked_about(site, monkeypatch, listed):
    site.level("full")
    monkeypatch.setattr(settings, "defense_never_block", listed)
    _blocked_by(site, "never-block list", asked=False)
    assert site.run()["held"] == 0 and actions(site.agent) == []


def test_a_revoked_agent_and_a_missing_key(site, monkeypatch):
    site.level("full")
    x("INSERT INTO agent_credentials (agent_id, token_sha256, revoked_at) VALUES (%(a)s, %(a)s, now())", {"a": site.agent})
    _blocked_by(site, "was revoked", asked=False)
    monkeypatch.setattr(signing, "KEY_PATH", "/nowhere")
    monkeypatch.setattr(signing, "_cache", {})
    _blocked_by(site, "signing key is missing", asked=False, agent=f"other-{site.tag}")


def test_limits_turn_action_into_asking(site, monkeypatch):
    site.level("full")
    monkeypatch.setattr(settings, "defense_max_per_host_hour", 2)
    for i in (1, 2):
        site.finding(rule_id="auth.password_guessing", severity="HIGH", ev={"rule_file": None, "remote_ip": f"10.2.0.{i}", "actor": None})
    assert site.run()["autonomous"] == 2
    _blocked_by(site, "on this host in the last hour")
    monkeypatch.setattr(settings, "defense_max_per_hour", 2)
    _blocked_by(site, "already 2 automatic actions in the last hour", agent=f"b-{site.tag}")


def test_an_address_blocked_on_many_hosts_may_be_shared(site, monkeypatch):
    site.level("reversible")
    monkeypatch.setattr(settings, "defense_max_hosts_per_address", 2)
    for i in (1, 2):
        a = f"m{i}-{site.tag}"
        site.finding(agent=a, rule_id="auth.password_guessing", severity="HIGH", ev={"rule_file": None, "remote_ip": "10.1.1.1", "actor": None})
        assert site.run()["autonomous"] == 1 and len(site.serve(agent=a)) == 1
    _blocked_by(site, "many people share")


def test_repeated_failures_make_it_ask(site, monkeypatch):
    site.level("reversible")
    monkeypatch.setattr(settings, "defense_max_failures_hour", 1)
    site.finding(rule_id="auth.password_guessing", severity="HIGH", ev={"rule_file": None, "remote_ip": "10.2.0.1", "actor": None})
    site.run()
    site.serve(ok=False)
    _blocked_by(site, "something is wrong")


def test_the_queue_for_people_is_never_flooded(site, monkeypatch):
    monkeypatch.setattr(settings, "defense_max_open_proposals", 1)
    site.finding()
    out = site.run()
    assert (out["two_person_queued"], out["held"]) == (1, 1) and "already waiting for people" in last(site.agent)["reason"]


def test_a_persons_no_is_respected(site):
    site.finding(rule_id="auth.password_guessing", severity="HIGH", ev={"rule_file": None, "remote_ip": "10.1.1.1", "actor": None})
    site.run()
    go(R.reject(actions(site.agent)[0]["id"], None, who="bob", src=AUTH, role="approver"))
    site.level("full")
    _blocked_by(site, "said no", asked=False)
    # And ending one early counts as a no as well.
    b = f"b-{site.tag}"
    site.finding(agent=b, rule_id="auth.password_guessing", severity="HIGH", ev={"rule_file": None, "remote_ip": "10.1.1.1", "actor": None})
    site.run()
    site.serve(agent=b)
    go(D.undo(actions(b)[0]["id"], who="bob", src=AUTH, role="approver"))
    assert [p["action_type"] for p in site.serve(agent=b)] == ["ip_unblock"]
    assert timed.state_of(actions(b)[0]) == "ended early"
    time.sleep(0.05)
    _blocked_by(site, "a person ended", asked=False, agent=b, seconds_ago=0)


def test_undo_takes_one_person_and_happens_once(site):
    site.level("reversible")
    site.finding()
    site.run()
    aid = actions(site.agent, action_type="ip_block")[0]["id"]
    with pytest.raises(HTTPException) as e:                 # not there yet
        go(D.undo(aid, who="bob", src=AUTH, role="approver"))
    assert e.value.status_code == 409
    site.serve()
    out = go(D.undo(aid, who="bob", src=AUTH, role="approver"))
    with pytest.raises(HTTPException) as e:
        go(D.undo(aid, who="carol", src=AUTH, role="approver"))
    assert e.value.status_code == 409 and "on its way" in e.value.detail
    p = site.serve()[0]
    assert (p["action_id"], p["action_type"], p["params"]) == (out["id"], "ip_unblock", {"reverses": aid, "address": "10.9.8.7"})
    assert not [r for r in go(D.in_force()) if r["id"] == aid]
    kill = x("INSERT INTO response_actions (agent_id, action_type, requested_by, status) VALUES ('a','process_kill','x','completed') RETURNING id")["id"]
    with pytest.raises(HTTPException) as e:
        go(D.undo(kill, who="bob", src=AUTH, role="approver"))
    assert e.value.status_code == 404


def _order(site, **kw):
    r = go(D.ask(D.RequestIn(agent_id=site.agent, action_type="reflex_arm", params={"trigger": "decoy_touched", "do": ["session_pause", "ip_block"], "minutes": 10} | kw), who="ann"))
    for who in ("bob", "carol"):
        go(R.approve(r["id"], None, who=who, src=AUTH, role="approver"))
    assert [p["params"]["do"] for p in site.serve()] == [["session_pause", "ip_block"]]
    return r["id"]


def test_the_emergency_stop_stops_everything(site):
    order = _order(site)
    site.level("full")
    site.finding()
    site.run()
    site.serve()                                             # in force: a freeze and a block
    site.finding(ev={"rule_file": None, "remote_ip": "10.3.3.3", "actor": None}, rule_id="auth.password_guessing", severity="HIGH")
    site.run()                                               # signed, not fetched
    x("UPDATE agent_clock SET seen_at = now() - interval '5 minutes'")
    out = go(D.stop(D.StopIn(reason="wrong person frozen"), who="bob", src=AUTH))
    assert (out["withdrawn"], out["ending"], out["orders_called_back"], out["not_reached_yet"]) == (1, 2, 1, [site.agent])
    assert sorted(p["action_type"] for p in site.serve()) == ["ip_unblock", "reflex_disarm", "session_resume"]
    assert not [r for r in go(D.in_force()) if r["agent_id"] == site.agent] and timed.state_of(actions(site.agent, id=order)[0]) == "ended early"
    p = go(E.policy())
    assert p["stopped"] and p["level"] == "advisory" and "wrong person frozen" in p["why_advisory"]
    site.finding(ev={"rule_file": None, "remote_ip": "10.4.4.4", "actor": None}, rule_id="auth.password_guessing", severity="HIGH")
    assert site.run()["autonomous"] == 0
    # One person can go back to asking; acting again takes two.
    assert go(D.set_policy(D.PolicyIn(level="full"), who="ann", src=AUTH, role="admin"))["stopped"]
    assert not go(D.set_policy(D.PolicyIn(level="advisory"), who="ann", src=AUTH, role="admin"))["stopped"]


def test_a_stop_and_a_decision_cannot_cross(site):
    """However they interleave, nothing the engine signed is left waiting after a stop."""
    for i in range(12):
        site.level("reversible")
        site.finding(rule_id="auth.password_guessing", severity="HIGH", ev={"rule_file": None, "remote_ip": f"10.5.0.{i + 1}", "actor": None}, agent=f"r{i}-{site.tag}")

        async def race():
            await asyncio.gather(E.run_pass(), E.emergency_stop("bob", AUTH, "", True))
        go(race())
        assert q("SELECT id FROM response_actions WHERE origin='engine' AND status='approved'") == []


def test_a_timed_action_ends_when_the_agent_says_so(site):
    site.level("reversible")
    site.finding()
    site.run()
    site.serve()
    aid = actions(site.agent, action_type="ip_block")[0]["id"]
    x("UPDATE response_actions SET ends_at = now() - interval '6 minutes' WHERE id=%(i)s", {"i": aid})
    assert timed.state_of(actions(site.agent, id=aid)[0]) == "time is up, end not confirmed yet"
    go(E.tidy())
    assert q("SELECT 1 FROM notifications WHERE dedup_key=%(k)s", {"k": f"defense:unconfirmed:{aid}"})
    with pytest.raises(HTTPException) as e:
        go(D.ended("another", D.EndedIn(ref=str(aid), how="expired", at=iso()), f"Bearer {TOKEN}"))
    assert e.value.status_code == 404
    note = D.EndedIn(ref=str(aid), how="expired", output="gone", at=iso())
    assert go(D.ended(site.agent, note, f"Bearer {TOKEN}"))["recorded"] is True
    assert go(D.ended(site.agent, note, f"Bearer {TOKEN}"))["recorded"] is False
    assert timed.state_of(actions(site.agent, id=aid)[0]) == "ended"


def test_a_command_nobody_fetched_is_closed(site):
    site.level("reversible")
    site.finding()
    site.run()
    x("UPDATE response_actions SET approved_at = now() - interval '11 minutes' WHERE status='approved' AND agent_id=%(a)s", {"a": site.agent})
    go(E.tidy())
    assert actions(site.agent, action_type="ip_block")[0]["status"] == "expired" and site.poll() == []


# -------------------------------------------------------------------------- standing orders ------
def _note(order, ref="order-1-1-1", **kw):
    return D.ReflexIn(**({"order": order, "trigger": "decoy_touched", "event": dict(ACTOR), "event_at": iso(0.4), "took_ms": 310, "done": [
        {"ref": ref + "-0", "type": "session_pause", "params": {"session": 7, "user": "eve", "minutes": 10}, "ok": True, "output": "frozen", "at": iso(0.2)},
        {"ref": ref + "-1", "type": "ip_block", "params": {"address": "10.9.8.7", "minutes": 10}, "ok": True, "output": "blocked", "at": iso(0.1)}]} | kw))


def test_what_a_standing_order_did_is_recorded_once_and_not_done_again(site):
    order = _order(site)
    site.level("full")
    note = _note(order)
    assert go(D.reflex(site.agent, note, f"Bearer {TOKEN}")) == {"recorded": 2} and go(D.reflex(site.agent, note, f"Bearer {TOKEN}")) == {"recorded": 0}
    done = actions(site.agent, origin="reflex")
    assert [(a["action_type"], timed.state_of(a), [p["approver"] for p in a["approvals"]]) for a in done] == [
        ("session_pause", "in force", ["bob", "carol"]), ("ip_block", "in force", ["bob", "carol"])]
    site.finding(seconds_ago=0.5)                            # the same event arrives through detection
    assert site.run()["autonomous"] == 0
    s = go(D.stats())["sentinel"]
    assert (s["auto_executed"], s["by_standing_order"], s["median_ms"]) == (2, 2, 310)
    # The agent names it by its own reference when it ends; and it can be ended early from here.
    assert go(D.ended(site.agent, D.EndedIn(ref="order-1-1-1-1", how="expired", at=iso()), f"Bearer {TOKEN}"))["recorded"]
    go(D.undo(done[0]["id"], who="bob", src=AUTH, role="approver"))
    assert site.serve()[0]["params"] == {"reverses": done[0]["id"], "session": 7}


def test_an_order_this_server_never_gave_is_an_alarm(site):
    assert go(D.reflex(site.agent, _note(999999999), f"Bearer {TOKEN}"))["recorded"] == 2
    assert {n["severity"] for n in q("SELECT severity FROM notifications WHERE dedup_key LIKE 'defense:reflex:%%'")} == {"critical"}


def test_an_agent_cannot_speak_for_another(site):
    token = go(__import__("app.agent_auth", fromlist=["x"]).issue(f"own-{site.tag}", "test"))
    for call in (D.reflex(site.agent, _note(1), f"Bearer {token}"), D.ended(site.agent, D.EndedIn(ref="1", how="expired", at=iso()), f"Bearer {token}"),
                 D.reflex(f"own-{site.tag}", _note(1), f"Bearer {TOKEN}"), D.reflex(site.agent, _note(1), None)):
        with pytest.raises(HTTPException) as e:
            go(call)
        assert e.value.status_code in (401, 403)


# --------------------------------------------------------------------------------- fire drill ----
def _drill_finding(site, p, address=None):
    return site.finding(rule_id=E.DRILL_RULE, source_tool="agent", severity="INFO", triage_status="resolved",
                        ev={"rule_file": None, "actor": None, "drill_id": p["params"]["drill_id"], "remote_ip": address or p["params"]["address"]})


def test_a_drill_goes_through_the_whole_chain_at_any_level(site):
    site.poll()                                              # so the server has seen this agent
    d = go(D.drill(D.DrillIn(agent_id=site.agent), who="ann", src=AUTH, role="admin"))
    with pytest.raises(HTTPException):
        go(D.drill(D.DrillIn(agent_id=site.agent), who="ann", src=AUTH, role="admin"))
    marker = site.serve()[0]
    assert marker["action_type"] == "drill" and marker["params"] == {"drill_id": d["id"], "address": d["address"]}
    assert go(D.drills())[0]["passed"] is None
    _drill_finding(site, marker)
    assert site.run()["autonomous"] == 1
    block = site.serve()[0]
    assert (block["action_type"], block["params"]["address"], block["params"]["minutes"]) == ("ip_block", d["address"], 1)
    r = go(D.drills())[0]
    assert r["passed"] is True and 0 < r["event_to_action_s"] < 10 and [s["at"] is not None for s in r["stages"]] == [True] * 6 + [False]
    s = go(D.stats())["sentinel"]
    assert s["decisions"] == 0 and s["median_ms"] is None    # practice never counts


def test_a_drill_nobody_started_does_nothing(site):
    _drill_finding(site, {"params": {"drill_id": 987654, "address": "192.0.2.7"}})
    out = site.run()
    assert (out["autonomous"], out["held"]) == (0, 1) and "nobody started this drill" in last(site.agent)["reason"]


def test_a_failed_drill_says_where_the_chain_is_broken(site):
    with pytest.raises(HTTPException) as e:
        go(D.drill(D.DrillIn(agent_id=site.agent), who="ann", src=AUTH, role="admin"))
    assert e.value.status_code == 409 and "has not asked for commands" in e.value.detail
    site.poll()
    go(D.drill(D.DrillIn(agent_id=site.agent), who="ann", src=AUTH, role="admin"))
    site.serve()
    x("UPDATE defense_drills SET started_at = started_at - interval '5 minutes'")
    r = go(D.drills())[0]
    assert r["passed"] is False and "INTEL_LOOP_SEC" in r["problem"]
    go(D.drill(D.DrillIn(agent_id=site.agent), who="ann", src=AUTH, role="admin"))
    site.serve(ok=False, output="no kernel sensor")
    assert go(D.drills())[0]["problem"] == "no kernel sensor"


# ------------------------------------------------------------------- health, repairs, delivery ---
def test_health_says_whether_it_would_act(site):
    h = go(D.health())
    assert h["works"] is False and h["acts_alone"] == [] and "would do nothing" in h["summary"]
    go(E.beat({}))
    x("INSERT INTO heartbeats (name, detail) VALUES ('detection', '{\"every_s\": 10}')")
    site.poll()
    h = go(D.health())
    assert h["works"], h["checks"]
    assert "only asks" in h["summary"]
    site.level("reversible")
    assert go(D.health())["acts_alone"] == ["ip_block"]
    x("UPDATE heartbeats SET at = now() - interval '10 minutes' WHERE name='detection'")
    assert go(D.health())["acts_alone"] == []


def test_a_file_repair_waits_for_two_people(site):
    host = f"host-{site.agent}"
    none = go(D.heal(D.HealIn(target="/etc/sudoers", asset_id=host), who="ann"))
    assert none["status"] == "not_executed" and none["action_id"] is None
    fid = site.finding(severity="MEDIUM", ev={"rule_file": "vyrex/fim_sudoers.yml", "actor": {"path": "/etc/sudoers", "sha256": SHA}})
    out = go(D.heal(D.HealIn(target="/etc/sudoers", asset_id=host), who="ann"))
    a = actions(site.agent, id=out["action_id"])[0]
    assert out["executed"] is False and a["status"] == "pending_approval" and a["params"]["bad_sha256"] == SHA and a["params"]["finding_id"] == fid
    for who in ("bob", "carol"):
        go(R.approve(a["id"], None, who=who, src=AUTH, role="approver"))
    assert [p["action_type"] for p in site.serve()] == ["file_rollback"]
    assert next(r for r in go(D.remediations()) if r["action_id"] == a["id"])["state"] == "done"


def test_a_waiting_agent_gets_the_command_at_once(site):
    async def race():
        started = time.monotonic()
        poll = asyncio.create_task(R.poll_commands(site.agent, f"Bearer {TOKEN}", None, wait=8))
        await asyncio.sleep(0.4)
        async with db.transaction() as conn:
            await R.issue_signed(conn, site.agent, "ip_block", {"address": "10.0.0.1", "minutes": 1}, "x", origin="engine", approval={}, why={})
        timed.wake()
        return await poll, time.monotonic() - started
    got, took = go(race())
    assert len(got) == 1 and took < 1.0


def test_a_poll_with_nothing_to_send_ends_and_claims_nothing_for_a_caller_who_left(site):
    started = time.monotonic()
    assert go(R.poll_commands(site.agent, f"Bearer {TOKEN}", None, wait=1.2)) == [] and 1.1 < time.monotonic() - started < 3

    class Gone:
        async def is_disconnected(self):
            return True

    async def left():
        poll = asyncio.create_task(R.poll_commands(site.agent, f"Bearer {TOKEN}", None, wait=8, request=Gone()))
        await asyncio.sleep(0.3)
        async with db.transaction() as conn:
            await R.issue_signed(conn, site.agent, "ip_block", {"address": "10.0.0.1", "minutes": 1}, "x", origin="engine", approval={}, why={})
        timed.wake()
        return await poll
    assert go(left()) == [] and actions(site.agent)[0]["status"] == "approved"


def test_a_command_lost_on_the_way_is_sent_again_with_the_same_nonce(site):
    site.level("reversible")
    site.finding()
    site.run()
    first = site.poll()
    assert site.poll() == []
    x("UPDATE response_actions SET dispatched_at = now() - interval '25 seconds' WHERE id=%(i)s", {"i": first[0]["action_id"]})
    assert site.poll() == first
    x("UPDATE response_actions SET dispatched_at = now() - interval '25 seconds', approved_at = now() - interval '11 minutes' WHERE id=%(i)s", {"i": first[0]["action_id"]})
    assert site.poll() == []


def test_trip_is_practice_and_reaches_no_host(site):
    i = x("INSERT INTO honeytokens (name, kind) VALUES (%(n)s, 'file') RETURNING id", {"n": f"t-{site.tag}"})["id"]
    before = q("SELECT count(*) AS n FROM response_actions")[0]["n"]
    out = go(D.trip_decoy(i, D.TripIn(source="10.0.0.5"), who="ann"))
    assert out["practice"] and "nothing was blocked" in out["note"] and q("SELECT count(*) AS n FROM response_actions")[0]["n"] == before


def test_a_host_that_cannot_block_is_named_before_an_attack_and_not_sent_the_order(site):
    def poll(cannot):
        return go(R.poll_commands(site.agent, f"Bearer {TOKEN}", iso(), x_agent_cannot=cannot))

    def check():
        return next(c for c in go(D.health())["checks"] if c["name"] == "Hosts can carry it out")
    x("DELETE FROM agent_clock")
    site.level("full")
    poll("ip_block=nft is not installed;nonsense=1\n")
    c = check()
    assert not c["ok"] and c["needed"] and f"{site.agent} cannot block: nft is not installed" in c["text"]
    site.finding()
    out = site.run()                                    # the freeze goes out, the block does not
    assert (out["autonomous"], out["held"]) == (1, 1) and [p["action_type"] for p in site.serve()] == ["session_pause"]
    held = q("SELECT reason FROM defense_decisions WHERE agent_id=%(a)s AND mode='held'", {"a": site.agent})
    assert "cannot do it: nft is not installed" in held[0]["reason"]
    poll("")
    assert check()["ok"]
    site.finding()
    assert site.run()["autonomous"] == 1 and [p["action_type"] for p in site.poll()] == ["ip_block"]


def test_what_a_host_says_about_itself_is_read_with_care():
    assert timed.cannot(None) == timed.cannot("") == timed.cannot(";;=;x=y") == {}
    assert timed.cannot("ip_block;session_pause=no numbers") == {"ip_block": "it did not say why", "session_pause": "no numbers"}
