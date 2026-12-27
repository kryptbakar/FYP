"""The AI analyst looks into new attacks by itself (app/analyst.py), and only when it can."""
from __future__ import annotations

import json

import pytest

from app import analyst, duty
from app.config import settings
from test_duty import finding, go, host, pytestmark, x  # noqa: F401 - host is a fixture


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    """No other test's work in the way, and what is written here is put back."""
    monkeypatch.setattr(settings, "investigate_per_hour", 500)
    x("UPDATE investigations SET status = 'cancelled' WHERE status IN ('queued', 'running')")
    old = x("DELETE FROM analyst_beat RETURNING at, detail")
    yield
    x("DELETE FROM analyst_beat")
    for r in old or []:
        x("INSERT INTO analyst_beat (at, detail) VALUES (%s, %s)", r["at"], json.dumps(r["detail"]))


def beat(ready=True, seconds_ago=0, why=None):
    x("INSERT INTO analyst_beat (at, detail) VALUES (now() - make_interval(secs => %s), %s) ON CONFLICT (only_one) DO UPDATE SET at = EXCLUDED.at, detail = EXCLUDED.detail",
      seconds_ago, json.dumps({"model": "m", "ready": ready, "why_not": why}))


def mine(host):
    return x("SELECT i.* FROM investigations i JOIN findings f ON f.id = i.subject_id WHERE i.subject_type = 'finding' AND f.asset_id = %s ORDER BY i.id", host)


def until(host, rounds=60):
    """Other tests leave urgent findings behind; let the analyst work through what is before ours."""
    for _ in range(rounds):
        go(analyst.run())
        if got := mine(host):
            return got
        x("UPDATE investigations SET status = 'cancelled' WHERE status IN ('queued', 'running')")
    return []


def test_a_new_attack_is_looked_into_without_anybody_asking(host):
    f = finding(host, "sigma.shell", "CRITICAL")
    beat()
    got = until(host)
    assert len(got) == 1 and got[0]["subject_id"] == f and got[0]["trigger_type"] == "automatic" and got[0]["requested_by"] == "vyrex"
    o = x("SELECT trigger_type, payload FROM investigation_outbox WHERE event_key = %s", got[0]["idempotency_key"])
    assert o[0]["trigger_type"] == "automatic" and o[0]["payload"]["subject_id"] == f
    go(analyst.run())                                    # one at a time: ours is still queued
    assert len(x("SELECT 1 AS y FROM investigations WHERE status = 'queued'")) == 1


def test_twenty_commands_of_one_intruder_are_one_question(host):
    for _ in range(3):
        finding(host, "sigma.shell", "CRITICAL")
    beat()
    assert len(until(host)) == 1
    x("UPDATE investigations SET status = 'completed' WHERE status = 'queued'")
    before = len(mine(host))
    for _ in range(5):
        go(analyst.run())
        x("UPDATE investigations SET status = 'completed' WHERE status = 'queued'")
    assert len(mine(host)) == before


@pytest.mark.parametrize("how", ["gone", "stale", "no model", "switched off", "limit"])
def test_nothing_is_queued_when_nobody_would_work_it_off(host, monkeypatch, how):
    finding(host, "sigma.shell", "CRITICAL")
    if how == "stale":
        beat(seconds_ago=600)
    elif how == "no model":
        beat(ready=False, why="the model m is not installed on the model server")
        assert go(analyst.state())["why_not"].endswith("model server")
    elif how != "gone":
        beat()
        monkeypatch.setattr(settings, "investigate_per_hour", 0 if how == "switched off" else 1)
        if how == "limit":
            x("INSERT INTO investigations (investigation_id, subject_type, subject_id, trigger_type, status) VALUES (gen_random_uuid()::text, 'incident', 0, 'automatic', 'completed')")
    before = x("SELECT count(*) AS n FROM investigations")[0]["n"]
    go(analyst.run())
    assert x("SELECT count(*) AS n FROM investigations")[0]["n"] == before


def test_an_escalation_is_always_worth_a_message(host):
    f = finding(host, "sigma.shell", "CRITICAL")
    x("INSERT INTO investigations (investigation_id, subject_type, subject_id, status, finished_at) VALUES (%s, 'finding', %s, 'completed', now())", f"esc-{f}", f)
    x("INSERT INTO triage_reports (investigation_id, recommended_severity, recommended_disposition, confidence, summary) VALUES (%s, 'LOW', 'ESCALATE', 0.5, 's')", f"esc-{f}")
    go(analyst.run())
    n = x("SELECT severity FROM notifications WHERE dedup_key = %s", f"agent:escalate:{f}")
    assert n and n[0]["severity"] == "high", "ESCALATE with LOW made an alert that no channel sends"


def test_the_status_says_whether_it_is_there(host):
    s = go(analyst.state())
    assert s["up"] is False and s["ready"] is False and "not running" in s["why_not"]
    beat()
    s = go(analyst.state())
    assert s["up"] and s["ready"] and s["model"] == "m" and s["why_not"] is None


def test_old_telemetry_goes_once_a_day_and_only_when_the_site_says_so(host, monkeypatch):
    from app import retention
    ran = []
    monkeypatch.setattr(retention, "run", lambda: ran.append(1) or {"timescale": {"rows": 2}, "opensearch": {"docs": 3}})
    monkeypatch.setattr(settings, "telemetry_purge", False)
    assert go(duty.old_telemetry()) == 0 and not ran
    monkeypatch.setattr(settings, "telemetry_purge", True)
    if not x("SELECT 1 AS y FROM action_audit WHERE event = 'retention_purge' AND created_at > now() - interval '24 hours'"):
        assert go(duty.old_telemetry()) == 5 and ran


def test_a_report_without_the_model_is_done_again(host):
    """The model was away for two minutes: nine cases got a report without a verdict and were never looked at again."""
    finding(host, "sigma.shell", "CRITICAL")
    beat()
    first = until(host)[0]["investigation_id"]
    x("UPDATE investigations SET status = 'partial', finished_at = now() WHERE investigation_id = %s", first)
    x("INSERT INTO investigation_steps (investigation_id, node, status, reason) VALUES (%s, 'synthesize', 'failed', 'model unavailable: circuit breaker open')", first)
    picked = lambda: (go(analyst.pick()) or {}).get("asset_id") == host  # noqa: E731
    others = "UPDATE findings SET triage_status = 'resolved' WHERE asset_id <> %s AND triage_status = 'open' RETURNING id"
    put_back = [r["id"] for r in x(others, host)]
    try:
        assert not picked(), "not at once: the model may still be away"
        x("UPDATE investigations SET finished_at = now() - interval '5 minutes' WHERE investigation_id = %s", first)
        assert picked()
        x("UPDATE investigation_steps SET reason = 'the answer could not be read' WHERE investigation_id = %s", first)
        assert not picked(), "the model did answer"
    finally:
        x("UPDATE findings SET triage_status = 'open' WHERE id = ANY(%s)", put_back)
