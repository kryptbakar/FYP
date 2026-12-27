"""What must happen without anybody pressing a button: alerts, cases, playbooks, delivery, expiries.

Every test here fails on the code before 2026-12-27, where all of it waited for a click, an e-mail
was only ever marked "queued", and a playbook asked the wrong name to act. Real Postgres (each test
uses its own host names), a real SMTP conversation and a real HTTP receiver.
"""
from __future__ import annotations

import asyncio
import http.server
import json
import socketserver
import threading
import uuid

import psycopg
import pytest
from fastapi import HTTPException
from psycopg.rows import dict_row

from app import agent_auth, cases, db, delivery, duty, playbooks, reach, schema
from app.config import settings
from app.routers import alerts as A
from app.routers import incidents as I
from app.routers import playbooks as P
from app.routers import triage as T


def _db_available() -> bool:
    try:
        with psycopg.connect(f"{settings.postgres_dsn} connect_timeout=2"):
            return True
    except Exception:  # noqa: BLE001
        return False


pytestmark = pytest.mark.skipif(not _db_available(), reason="no Postgres available")


def go(coro):
    return asyncio.run(coro)


def x(sql: str, *args):
    with psycopg.connect(settings.postgres_dsn, autocommit=True, row_factory=dict_row) as c:
        cur = c.execute(sql, args)
        return cur.fetchall() if cur.description else []


@pytest.fixture()
def host():
    """A host of its own. What the test made is closed afterwards, so no later test meets it."""
    schema.ensure_schema()
    schema.augment_findings()
    h = f"duty-{uuid.uuid4().hex[:8]}"
    x("INSERT INTO assets (host_id, hostname) VALUES (%s, %s)", h, h)
    yield h
    x("UPDATE findings SET triage_status = 'resolved', triaged_at = now() + interval '1 day' WHERE asset_id = %s", h)
    x("UPDATE incidents SET status = 'closed' WHERE host = %s", h)
    x("UPDATE playbooks SET enabled = false WHERE id LIKE 'pb-test-%%'")
    x("DELETE FROM alert_rules WHERE channel_id IN (SELECT id FROM alert_channels WHERE name LIKE 'test-%%')")
    x("UPDATE alert_channels SET enabled = false WHERE name LIKE 'test-%%'")


def finding(host: str, rule: str = "sigma.test", severity: str = "HIGH", tool: str = "sigma", minutes_ago: float = 0, **kw) -> int:
    ev = {"last_event_at": x("SELECT (now() - make_interval(secs => %s))::text AS t", minutes_ago * 60)[0]["t"]} | kw.pop("ev", {})
    cols = {"asset_id": host, "domain": "endpoint", "rule_id": rule, "title": f"Sigma: {rule} [x]", "severity": severity, "source_tool": tool,
            "evidence": json.dumps(ev), "fingerprint": uuid.uuid4().hex, "status": "open"} | kw
    return x(f"INSERT INTO findings ({', '.join(cols)}, first_seen, last_seen) VALUES ({', '.join(['%s'] * len(cols))}, now() - make_interval(secs => {minutes_ago * 60}), now()) RETURNING id",
             *cols.values())[0]["id"]


def notes(host: str, kind: str | None = None) -> list[dict]:
    return x("SELECT * FROM notifications WHERE title LIKE %s AND (%s::text IS NULL OR kind = %s) ORDER BY id", f"%{host}%", kind, kind)


def case_of(host: str) -> list[dict]:
    return x("SELECT i.*, (SELECT count(*) FROM incident_findings l WHERE l.incident_id = i.id) AS n FROM incidents i WHERE host = %s ORDER BY id", host)


# -------------------------------------------------------------------------------------- alerts ---
def test_an_attack_raises_one_alert_and_a_burst_is_not_twenty(host):
    for _ in range(3):
        finding(host)
    go(duty.alerts())
    go(duty.alerts())
    assert [n["kind"] for n in notes(host)] == ["attack_seen"]


def test_a_second_attack_later_the_same_day_is_told_again(host):
    first = finding(host, minutes_ago=60)
    go(duty.alerts())
    x("UPDATE notifications SET created_at = now() - interval '59 minutes' WHERE title LIKE %s", f"%{host}%")
    x("UPDATE findings SET triage_status = 'resolved', triaged_at = now() WHERE id = %s", first)
    second = finding(host)
    go(duty.alerts())
    assert [n["ref_id"] for n in notes(host, "attack_seen")] == [str(first), str(second)]


@pytest.mark.parametrize("kw, kind", [
    ({"tool": "trivy", "severity": "CRITICAL", "rule": "vuln.x", "cve_id": "CVE-2023-34362", "kev": True}, "known_exploited"),
    ({"tool": "trivy", "severity": "HIGH", "rule": "vuln.x", "risk_score": 85}, "critical_finding"),
    ({"tool": "trivy", "severity": "HIGH", "rule": "vuln.x", "risk_score": 60}, None),
    ({"severity": "LOW"}, None),
    ({"rule": "vyrex.drill"}, None),
    ({"triage_status": "false_positive"}, None)])
def test_what_is_urgent(host, kw, kind):
    finding(host, **kw)
    go(duty.alerts())
    assert [n["kind"] for n in notes(host)] == ([kind] if kind else [])


# --------------------------------------------------------------------------------------- cases ---
def test_everything_seen_on_a_host_under_attack_is_one_case_and_later_signs_join_it(host):
    finding(host, "sigma.shell", attack="T1059")
    finding(host, "sigma.cron", "LOW", attack="T1053.003")
    go(cases.build())
    [c] = case_of(host)
    assert (c["n"], c["severity"], c["created_by"], c["auto_created"]) == (2, "high", "soc-auto", True) and c["sla_due"]
    assert x("SELECT count(*) AS n FROM case_tasks WHERE incident_id = %s", c["id"])[0]["n"] == len(cases.ATTACK_TASKS)
    finding(host, "misp.c2", "CRITICAL", "misp", attack="T1071.001", ev={"remote_ip": "198.51.100.9"}, threat_intel=json.dumps({"indicator": "198.51.100.9", "type": "ip-dst"}))
    go(cases.build())
    [d] = case_of(host)
    assert (d["id"], d["n"], d["severity"]) == (c["id"], 3, "critical") and d["sla_due"] < c["sla_due"], "a new sign joins, raises the severity and shortens the deadline"
    assert {"type": "ip", "value": "198.51.100.9", "is_ioc": True} in x("SELECT type, value, is_ioc FROM case_observables WHERE incident_id = %s", c["id"])


def test_one_weak_sign_is_not_a_case_and_two_replicas_open_one(host):
    finding(host, "sigma.cron", "LOW")
    go(cases.build())
    assert case_of(host) == []
    finding(host, "sigma.shell")

    async def both():
        await asyncio.gather(cases.build(), cases.build())
    go(both())
    assert len(case_of(host)) == 1


def test_a_new_attack_after_the_case_was_closed_is_a_new_case(host):
    finding(host)
    go(cases.build())
    go(I.patch_incident(case_of(host)[0]["id"], I.IncidentPatch(status="resolved")))
    finding(host, "sigma.other")
    go(cases.build())
    assert [c["status"] for c in case_of(host)] == ["resolved", "open"]


def test_a_case_status_or_severity_that_does_not_exist_is_refused(host):
    finding(host)
    go(cases.build())
    i = case_of(host)[0]["id"]
    for bad in ({"status": "banana"}, {"severity": "very"}):
        with pytest.raises(HTTPException) as e:
            go(I.patch_incident(i, I.IncidentPatch(**bad)))
        assert e.value.status_code == 400


# ----------------------------------------------------------------- what ends, and what returns ---
def test_an_accepted_risk_opens_again_the_day_after(host):
    f = finding(host, tool="trivy")
    x("UPDATE findings SET triage_status = 'risk_accepted', risk_accepted_until = current_date - 1, triaged_by = 'ann' WHERE id = %s", f)
    go(duty.accepted_risks())
    [r] = x("SELECT triage_status, triage_note, risk_accepted_until FROM findings WHERE id = %s", f)
    assert r["triage_status"] == "open" and "ann" in r["triage_note"] and r["risk_accepted_until"] is None
    assert notes(host, "acceptance_over")


def test_a_risk_cannot_be_accepted_until_yesterday(host):
    with pytest.raises(HTTPException) as e:
        go(T.triage(finding(host), T.TriageIn(status="risk_accepted", risk_accepted_until="2020-01-01")))
    assert e.value.status_code == 400


def test_an_attack_that_was_dealt_with_and_happens_again_comes_back(host):
    dealt, false = finding(host), finding(host, "sigma.b")
    x("UPDATE findings SET triage_status = 'mitigated', triaged_at = now() - interval '1 hour', triaged_by = 'ann' WHERE id = %s", dealt)
    x("UPDATE findings SET triage_status = 'false_positive', triaged_at = now() - interval '1 hour' WHERE id = %s", false)
    go(duty.came_back())
    assert {r["id"]: r["triage_status"] for r in x("SELECT id, triage_status FROM findings WHERE asset_id = %s", host)} == {dealt: "open", false: "false_positive"}
    assert notes(host, "came_back")


# ----------------------------------------------------------------------------------- playbooks ---
def playbook(trigger: str, actions: list[dict]) -> str:
    i = f"pb-test-{uuid.uuid4().hex[:6]}"
    x("INSERT INTO playbooks (id, name, trigger, actions, enabled, since) VALUES (%s, %s, %s, %s, true, now() - interval '1 minute')", i, i, trigger, json.dumps(actions))
    return i


CONTAIN = [{"type": "notify"}, {"type": "open_incident"}, {"type": "propose_containment", "params": {"action": "network_isolate"}}]


def test_a_playbook_starts_by_itself_and_asks_the_agent_not_the_host_name(host):
    agent = f"agent-{host}"
    x("INSERT INTO agent_credentials (agent_id, token_sha256, created_by, host_id) VALUES (%s, %s, 't', %s)", agent, uuid.uuid4().hex, host)
    pb = playbook("attack_seen", CONTAIN)
    f = finding(host)
    go(duty.alerts())
    go(cases.build())
    go(playbooks.triggered())
    go(playbooks.triggered())
    [run] = x("SELECT * FROM playbook_runs WHERE playbook_id = %s AND trigger_ref = %s", pb, f"finding:{f}")      # once, not at every round
    assert run["status"] == "completed", run["steps"]
    [a] = x("SELECT * FROM response_actions WHERE agent_id = %s", agent)
    assert (a["action_type"], a["status"], a["incident_id"]) == ("network_isolate", "pending_approval", case_of(host)[0]["id"]), "it asks; two people decide"
    assert len(case_of(host)) == 1 and len(notes(host)) == 1, "no second case and no second alert for the same thing"


def test_a_playbook_does_not_cut_off_a_host_for_a_missing_patch(host):
    pb = playbook("critical_finding", CONTAIN)
    f = finding(host, "vuln.x", "CRITICAL", "trivy", cve_id="CVE-2021-44228", kev=True)
    go(duty.alerts())
    go(playbooks.triggered())
    [run] = x("SELECT * FROM playbook_runs WHERE playbook_id = %s AND trigger_ref = %s", pb, f"finding:{f}")
    assert "a weakness, not an attack" in json.dumps(run["steps"]) and not x("SELECT 1 FROM response_actions WHERE agent_id = %s", host)


def test_a_host_without_an_agent_is_said_so(host):
    pb = playbook("manual", CONTAIN)
    r = go(P.run_playbook(pb, P.RunIn(finding_id=finding(host)), who="ann"))
    assert "no VYREX agent runs on" in r["steps"][-1]["detail"] and not r["steps"][-1]["ok"]


def test_switching_a_playbook_on_does_not_replay_the_past(host):
    pb = playbook("attack_seen", CONTAIN)
    x("UPDATE playbooks SET enabled = false WHERE id = %s", pb)
    finding(host)
    go(duty.alerts())
    go(P.patch_playbook(pb, P.PlaybookPatch(enabled=True)))
    go(playbooks.triggered())
    assert not x("SELECT 1 FROM playbook_runs WHERE playbook_id = %s", pb)


# ------------------------------------------------------------------------------------ delivery ---
class _Mail(socketserver.StreamRequestHandler):
    def handle(self):
        def say(t):
            self.wfile.write(t.encode() + b"\r\n")
        say("220 test")
        data = None
        while line := self.rfile.readline():
            t = line.decode().rstrip("\r\n")
            if data is not None:
                if t == ".":
                    self.server.got.append("\n".join(data))
                    data = None
                    say("250 ok")
                else:
                    data.append(t)
            elif t.upper().startswith("DATA"):
                data = []
                say("354 go")
            elif t.upper().startswith("QUIT"):
                say("221 bye")
                return
            else:
                say("250 ok")


class _Hook(http.server.BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        self.server.got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.send_response(self.server.answer)
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture()
def receiver():
    made = []

    def start(cls, handler, answer=200):
        s = cls(("127.0.0.1", 0), handler)
        s.got, s.answer, s.daemon_threads = [], answer, True
        threading.Thread(target=s.serve_forever, daemon=True).start()
        made.append(s)
        return s
    yield start
    for s in made:
        s.shutdown()
        s.server_close()


def channel(kind: str, target: str, **kw) -> dict:
    return go(A.add_channel(A.ChannelIn(name=f"test-{uuid.uuid4().hex[:6]}", type=kind, target=target, **kw)))


def state(ch: dict) -> list[tuple]:
    return [(d["status"], d["attempts"]) for d in x("SELECT status, attempts FROM alert_deliveries WHERE channel_id = %s ORDER BY id", ch["id"])]


def test_an_alert_is_mailed_once(host, receiver, monkeypatch):
    srv = receiver(socketserver.ThreadingTCPServer, _Mail)
    monkeypatch.setattr(settings, "smtp_host", "127.0.0.1")
    monkeypatch.setattr(settings, "smtp_port", srv.server_address[1])
    ch = channel("email", "duty@site.local")
    finding(host)
    go(duty.alerts())
    go(delivery.run())
    go(delivery.run())
    mine = [m for m in srv.got if host in m]
    assert len(mine) == 1 and "To: duty@site.local" in mine[0] and "Attack sign" in mine[0]
    assert ("delivered", 1) in state(ch)


def test_without_a_mail_server_it_says_failed_and_why(host, monkeypatch):
    monkeypatch.setattr(settings, "smtp_host", "")
    ch = channel("email", "duty@site.local")
    r = go(A.test_channel(ch["id"]))
    assert r["status"] == "failed" and "SMTP_HOST" in r["detail"], "it used to say queued, for ever"


def test_a_refused_webhook_is_tried_again_later_and_not_for_ever(host, receiver):
    srv = receiver(http.server.ThreadingHTTPServer, _Hook, answer=500)
    ch = channel("webhook", f"http://127.0.0.1:{srv.server_address[1]}/x")
    finding(host)
    go(duty.alerts())
    go(delivery.run())
    go(delivery.run())
    assert state(ch) == [("failed", 1)], "not at every round"
    x("UPDATE alert_deliveries SET next_try_at = now() WHERE channel_id = %s", ch["id"])
    srv.answer = 200
    go(delivery.run())
    assert state(ch) == [("delivered", 2)] and srv.got[-1]["kind"] == "attack_seen"
    srv.answer = 500
    finding(host, "sigma.other")
    go(duty.alerts())
    for _ in range(delivery.MAX_TRIES + 2):
        go(delivery.run())
        x("UPDATE alert_deliveries SET next_try_at = now() WHERE channel_id = %s AND next_try_at IS NOT NULL", ch["id"])
    assert state(ch)[-1] == ("gave up", delivery.MAX_TRIES)


def test_the_n8n_channel_is_left_alone_where_there_is_no_n8n(host, monkeypatch):
    """It ships with every installation and used to fail for ever on those without n8n."""
    n8n = x("SELECT id FROM alert_channels WHERE target = %s", delivery.N8N_CHANNEL)[0]["id"]
    x("DELETE FROM alert_deliveries WHERE channel_id = %s", n8n)
    real = delivery.socket.getaddrinfo
    there = []

    def look(name, *a, **k):
        if name == "n8n" and not there:
            raise OSError("no such name")
        return real("127.0.0.1" if name == "n8n" else name, *a, **k)
    monkeypatch.setattr(delivery.socket, "getaddrinfo", look)
    monkeypatch.setitem(delivery._absent, "at", -1e9)
    finding(host)
    go(duty.alerts())
    go(delivery.run())
    assert not x("SELECT 1 AS y FROM alert_deliveries WHERE channel_id = %s", n8n)
    assert "not installed" in next(c for c in go(A.list_channels()) if c["id"] == n8n)["waiting"]
    x("INSERT INTO notifications (dedup_key, kind, severity, title, created_at) VALUES (%s, 'attack_seen', 'critical', %s, now() - interval '3 hours')", f"old:{host}", f"old {host}")
    x("INSERT INTO notifications (dedup_key, kind, severity, title) VALUES (%s, 'automation', 'critical', %s)", f"own:{host}", f"own {host}")
    there.append(1)                                      # installed the same day: it gets the alert
    monkeypatch.setitem(delivery._absent, "at", -1e9)
    go(delivery.run())
    assert x("SELECT 1 AS y FROM alert_deliveries d JOIN notifications n ON n.id = d.notification_id WHERE d.channel_id = %s AND n.title LIKE %s", n8n, f"%{host}%")
    got = [r["title"] for r in x("SELECT n.title FROM alert_deliveries d JOIN notifications n ON n.id = d.notification_id WHERE d.channel_id = %s", n8n)]
    assert not {f"old {host}", f"own {host}"} & set(got), "not the whole day, and never what n8n itself wrote"
    x("DELETE FROM alert_deliveries WHERE channel_id = %s", n8n)
    x("DELETE FROM notifications WHERE dedup_key = ANY(%s)", [f"old:{host}", f"own:{host}"])
    monkeypatch.setitem(delivery._absent, "at", -1e9)


def test_n8n_gets_one_alert_per_finding_and_a_slow_answer_is_not_sent_twice(host, monkeypatch):
    """Two alerts about one finding, and one that was sent again after five seconds, opened three cases."""
    n8n = x("SELECT id FROM alert_channels WHERE target = %s", delivery.N8N_CHANNEL)[0]["id"]
    x("UPDATE alert_deliveries SET status = 'gave up', next_try_at = NULL WHERE channel_id = %s AND status IN ('queued', 'failed')", n8n)
    monkeypatch.setitem(delivery._absent, "at", 1e18)
    monkeypatch.setattr(delivery, "absent", lambda: _nothing())
    f = finding(host)
    note = "INSERT INTO notifications (dedup_key, kind, severity, title, ref_type, ref_id) VALUES (%s, %s, 'critical', %s, 'finding', %s)"
    x(note, f"a:{host}", "attack_seen", f"first {host}", str(f))
    asked = x("INSERT INTO findings (title, severity, asset_id, source_tool, domain, rule_id) VALUES ('t', 'HIGH', %s, 'sigma', 'network', 'r2') RETURNING id", host)[0]["id"]
    x("INSERT INTO investigations (investigation_id, subject_type, subject_id, status, requested_by) VALUES (%s, 'finding', %s, 'completed', 'n8n')", f"i-{host}", asked)
    x(note, f"b:{host}", "agent", f"own question {host}", str(asked))
    tries = []

    async def slow(url, body):
        if url == delivery.N8N_CHANNEL:
            tries.append(body)
            raise delivery.httpx.ReadTimeout("5 s")
        return "HTTP 200"
    monkeypatch.setattr(delivery, "_post", slow)
    go(delivery.run())
    x(note, f"c:{host}", "agent", f"second {host}", str(f))
    go(delivery.run())
    about = [t["subject"] for t in tries if host in t["subject"]]
    assert about == [f"first {host}"], "one alert, sent once, and not the verdict n8n asked for itself"
    rows = x("SELECT status, detail FROM alert_deliveries d JOIN notifications n ON n.id = d.notification_id WHERE d.channel_id = %s AND n.title = %s", n8n, f"first {host}")
    assert rows[0]["status"] == "delivered" and "its turn" in rows[0]["detail"]
    x("DELETE FROM alert_deliveries WHERE channel_id = %s", n8n)
    x("DELETE FROM notifications WHERE dedup_key = ANY(%s)", [f"{k}:{host}" for k in "abc"])


async def _nothing():
    return frozenset()


def test_an_alert_does_not_leave_the_site_unless_the_site_says_so(monkeypatch):
    monkeypatch.setattr(delivery.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))])
    ok, why = go(delivery.send({"type": "slack", "target": "https://hooks.example.com/x"}, "s", [{"severity": "high", "title": "t", "body": "b"}]))
    assert not ok and "outside this site" in why


def test_a_new_channel_gets_alerts_without_a_second_step(host):
    ch = channel("webhook", "http://127.0.0.1:9/x")
    assert next(c for c in go(A.list_channels()) if c["id"] == ch["id"])["rules"] == 1
    none = channel("webhook", "http://127.0.0.1:9/x", min_severity=None)
    assert next(c for c in go(A.list_channels()) if c["id"] == none["id"])["rules"] == 0


# ---------------------------------------------------------------------------------------- hunts ---
def test_a_hunt_says_what_it_waits_for_and_a_result_without_rows_closes_it(host):
    from app.routers import hunts as H
    agent = f"agent-{host}"
    with pytest.raises(HTTPException) as e:
        go(H.create_hunt(H.HuntIn(name="x", artifact="processes", target="nobody-here"), who="ann"))
    assert e.value.status_code == 404
    token = go(agent_auth.issue(agent, "t", host))
    h = go(H.create_hunt(H.HuntIn(name="x", artifact="processes", target=agent), who="ann"))
    assert "never checked in" in json.dumps(go(H.get_hunt(h["id"]))["waiting_for"])
    go(H.submit_results(h["id"], H.ResultIn(asset_id=host, rows=None, error="this host has no readable /proc"), authorization=f"Bearer {token}"))
    d = go(H.get_hunt(h["id"]))
    assert d["status"] == "completed" and d["results"][0]["error"].startswith("this host")


# --------------------------------------------------------------------------------- the loop itself ---
def test_one_job_that_fails_does_not_stop_the_others(host, monkeypatch):
    async def boom():
        raise RuntimeError("broken")
    monkeypatch.setattr(duty, "JOBS", (("a", "", 0, boom), *[j for j in duty.JOBS if j[0] == "alerts"]))
    monkeypatch.setattr(duty, "_last", {})
    finding(host)
    r = go(duty.run_round(now=0.0))
    assert "broken" in r["a"]["error"] and r["alerts"]["did"] >= 1 and notes(host)


def test_an_agent_that_cannot_act_is_named(host):
    known = {"a": {"revoked": False, "enrolled": True, "seen_at": x("SELECT now() AS t")[0]["t"], "cannot": "user_disable=usermod is not installed"}}
    assert "usermod" in reach.obstacle("a", known, "user_disable") and reach.obstacle("a", known, "process_kill") is None
    assert "ever checked in" in reach.obstacle("b", known)
    assert db is not None
