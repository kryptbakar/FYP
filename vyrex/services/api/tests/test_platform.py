"""The platform page and the headline numbers say what is, never what we would like.

Found 2026-12-27: "SEALED" on a server with a route to the internet, "workers active" with the
workers switched off, "150 findings" on a site with 600, "running rules" of a stopped detector.
"""
from __future__ import annotations

import asyncio
import uuid

import pytest
from psycopg.types.json import Jsonb

from app import db, selfcheck
from app.config import settings
from app.routers import findings, platform


def _db_available() -> bool:
    try:
        import psycopg
        with psycopg.connect(settings.postgres_dsn, connect_timeout=2) as c:
            return c.execute("SELECT to_regclass('public.self_checks') IS NOT NULL").fetchone()[0]
    except Exception:  # noqa: BLE001
        return False


needs_db = pytest.mark.skipif(not _db_available(), reason="needs the database")
HEAD = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"


def go(coro):
    return asyncio.run(coro)


def sql(q: str, *args):
    import psycopg
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as c:
        r = c.execute(q, args or None)
        return r.fetchall() if r.description else None


@pytest.fixture
def beats():
    """The heartbeat rows are put back as they were."""
    before = sql("SELECT name, at, detail FROM heartbeats")
    yield
    sql("DELETE FROM heartbeats")
    for name, at, detail in before:
        sql("INSERT INTO heartbeats (name, at, detail) VALUES (%s, %s, %s)", name, at, Jsonb(detail) if detail is not None else None)


def beat(name: str, detail: dict | None = None, ago: str = "0 seconds"):
    sql("INSERT INTO heartbeats (name, at, detail) VALUES (%s, now() - %s::interval, %s) "
        "ON CONFLICT (name) DO UPDATE SET at = EXCLUDED.at, detail = EXCLUDED.detail", name, ago, Jsonb(detail or {}))


def test_a_way_out_is_a_default_route():
    assert platform.way_out(HEAD + "eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n")
    assert not platform.way_out(HEAD + "eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n")
    assert not platform.way_out(HEAD)


@pytest.mark.parametrize("key,e,state,word", [
    ("suricata", {"s": 4000, "day": 3, "log": 5, "told": 20}, "on", "writing its log"),
    ("suricata", {"s": None, "day": 0, "log": 5, "told": 20}, "on", "no alert yet"),            # quiet, alive
    ("suricata", {"s": 60, "day": 3, "log": 5000, "told": 20}, "off", "written nothing"),        # dead, although it alerted
    ("zeek", {"s": 60, "day": 3, "log": 5, "told": 5000}, "off", "nothing from the sensor bridge"),
    ("zeek", {"s": 60, "day": 3}, "unknown", "bridge is not running"),
    ("wazuh", {"s": 600, "day": 40}, "on", "40 today"),
    ("wazuh", {"s": 90000, "day": 0}, "off", "ago"),
    ("falco", {}, "none", ""),
])
def test_a_sensor_is_judged_by_its_own_log_not_by_its_alerts(key, e, state, word):
    got, said = platform.sensor_state(key, e)
    assert got == state and word in said


@needs_db
@pytest.mark.parametrize("route,beat_,ago,state", [
    (True, {"ok": True, "sealed": ["api"], "open": []}, "1 hour", "open"),        # a good check does not outweigh a route
    (False, {"ok": True, "sealed": ["api"], "open": []}, "1 hour", "sealed"),
    (False, {"ok": False, "sealed": [], "open": [{"service": "n8n"}]}, "1 hour", "open"),
    (False, None, "", "sealed"),
    (None, {"ok": True, "sealed": ["api"], "open": []}, "20 days", "unknown"),
    (None, None, "", "unknown"),
])
def test_sealed_is_only_said_when_it_was_seen(beats, monkeypatch, route, beat_, ago, state):
    sql("DELETE FROM heartbeats WHERE name = 'airgap'")
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    if beat_ is not None:
        beat("airgap", beat_, ago)
    import builtins
    real = builtins.open

    def pretend(path, *a, **k):
        if path == "/proc/net/route":
            if route is None:
                raise OSError("no such file")
            import io
            return io.StringIO(HEAD + ("eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" if route else ""))
        return real(path, *a, **k)
    monkeypatch.setattr(builtins, "open", pretend)
    r = go(platform.air_gap())
    assert r["state"] == state and r["why"]
    if state == "open" and beat_ and not beat_["ok"]:
        assert "n8n" in r["why"]


@needs_db
def test_a_stopped_detector_runs_no_rules(beats):
    beat("detection", ago="10 minutes")
    sigma = next(t for t in go(platform.tools()) if t["key"] == "sigma")
    assert sigma["state"] in ("off", "none") and "running" not in sigma["now"]


@needs_db
def test_the_last_backup_is_the_real_one(beats):
    sql("DELETE FROM heartbeats WHERE name = 'backup'")
    line = lambda: next(k["how"] for k in go(platform.keeping()) if k["what"] == "Last backup")  # noqa: E731
    assert "none was ever made" in line()
    beat("backup", {"kb": 10}, "3 hours")
    assert line().startswith("3 hours ago")


@needs_db
def test_the_whole_answer_has_every_part(monkeypatch):
    platform._kept["answer"] = None
    r = go(platform.platform())
    assert [s["key"] for s in r["stages"]] == ["feeds", "door", "queue", "store", "detector", "scoring", "fusion"]
    assert {t["key"] for t in r["tools"]} == {t[0] for t in platform.TOOLS}
    assert all(s["state"] in ("on", "part", "off", "none", "unknown") for s in r["stages"] + r["tools"])


@needs_db
def test_an_old_all_right_is_not_an_all_right_now():
    name = f"test:{uuid.uuid4().hex[:8]}"
    go(selfcheck.keep(selfcheck.Check(name, "The test part works", True, "fine", "broken", "high")))
    try:
        one = lambda: next(c for c in go(selfcheck.status())["checks"] if c["name"] == name)  # noqa: E731
        assert one()["ok"] is True
        sql("UPDATE self_checks SET checked_at = now() - interval '2 days' WHERE name = %s", name)
        now = one()
        assert now["ok"] is None and "cannot be told" in now["detail"]
        assert name not in {p["name"] for p in go(selfcheck.status())["problems"]}
    finally:
        sql("DELETE FROM self_checks WHERE name = %s", name)


def test_a_dead_network_sensor_is_a_problem_and_a_quiet_one_is_not(monkeypatch):
    monkeypatch.setattr(settings, "timescale_dsn", "x")
    monkeypatch.setattr(selfcheck, "_feeds", lambda dsn: [("sensor-001", {"suricata": 30, "zeek": 9000}, 5)])
    got = {c.name: c for c in go(selfcheck.sensors())}
    assert got["sensor:suricata@sensor-001"].ok and not got["sensor:zeek@sensor-001"].ok
    assert "stopped" in got["sensor:zeek@sensor-001"].title


@needs_db
def test_the_headline_counts_every_open_finding():
    tag = f"tot-{uuid.uuid4().hex[:8]}"
    before = go(findings.open_totals())
    has_assets = sql("SELECT to_regclass('public.assets') IS NOT NULL")[0][0]
    try:
        if has_assets:
            sql("INSERT INTO assets (host_id) VALUES (%s)", tag)
        sql("INSERT INTO findings (dedup_key, asset_id, domain, title, severity, risk_score, kev, source_tool, consensus, triage_status) "
            "SELECT %s || g, %s, 'system', 'headline test', 'HIGH', 80, g <= 3, 'trivy', CASE WHEN g <= 5 THEN '{\"n_sources\": 2}'::jsonb ELSE '{}'::jsonb END, 'open' "
            "FROM generate_series(1, 300) g", tag, tag)
        sql("INSERT INTO findings (dedup_key, asset_id, domain, title, severity, source_tool, triage_status) VALUES (%s, %s, 'system', 'no score', 'HIGH', 'trivy', 'open')", tag + "u", tag)
        sql("INSERT INTO findings (dedup_key, asset_id, domain, title, severity, risk_score, source_tool, triage_status) VALUES (%s, %s, 'system', 'closed', 'HIGH', 99, 'trivy', 'resolved')", tag + "c", tag)
        now = go(findings.open_totals())
        assert now["n"] - before["n"] == 300 and now["unscored"] - before["unscored"] == 1
        assert now["kev"] - before["kev"] == 3 and now["agreed"] - before["agreed"] == 5
        assert now["by_asset"][tag] == {"n": 300, "top": 80.0}
        assert sum(now["bands"].values()) == now["n"]
    finally:
        sql("DELETE FROM findings WHERE asset_id = %s", tag)
        if has_assets:
            sql("DELETE FROM assets WHERE host_id = %s", tag)


def test_events_that_were_given_up_or_wait_too_long_are_a_problem():
    from datetime import datetime, timezone
    now = datetime(2026, 12, 27, 12, tzinfo=timezone.utc)

    def look(search=0, lost=0, last="2026-12-27T11:50:00.123456789Z", readers=("telemetry-workers", "telemetry-workers-search")):
        got = selfcheck.judge_queue({"TELEMETRY": {"consumer_detail": [{"name": n, "num_pending": search if n.endswith("search") else 0, "num_ack_pending": 0} for n in readers]},
                                     "TELEMETRY_DLQ": {"state": {"messages": lost, "last_ts": last}}}, now)
        return {c.name.split(":")[1]: c for c in got}
    assert all(c.ok for c in look().values())
    late = look(search=9000)
    assert late["telemetry-workers"].ok and not late["telemetry-workers-search"].ok and "9000 waiting" in late["telemetry-workers-search"].detail
    gone = look(lost=2727)["refused"]
    assert not gone.ok and "2727" in gone.detail and "10 minutes ago" in gone.detail
    assert look(lost=2727, last="2026-12-20T11:50:00Z")["refused"].ok                 # old news is not today's alarm
    assert not look(readers=("telemetry-workers",))["telemetry-workers-search"].ok      # the broker kept its old settings
    assert "telemetry-workers" not in look(readers=())                                   # a lab stream with its own names
