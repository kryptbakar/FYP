"""FR-RSP-05: (a) the fix-first plan's shares sum to 100% of removable risk, one command per
source package; (b) the blast radius lists every service, connection and user in the latest
snapshot that an action would interrupt, and says so when there is no snapshot."""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from app import decision_support as ds


def _f(cve, pkg, p=None, kev=False, fixed=None, src=None, verdict="vulnerable", release="ubuntu:jammy"):
    d = {"verdict": verdict, "release": release, "fixed_version": fixed, "source_package": src or pkg}
    return {"cve_id": cve, "package_name": pkg, "kev": kev, "exploit_pred": p,
            "exploit_pred_basis": "known_exploited" if kev else "model", "evidence": {"distro": d}}


FINDINGS = [
    _f("CVE-1", "libc6", kev=True, fixed="2.35-0ubuntu3.4", src="glibc"),
    _f("CVE-1", "libc-bin", kev=True, fixed="2.35-0ubuntu3.4", src="glibc"),    # same CVE, same upgrade
    _f("CVE-2", "libc6", p=0.2, fixed="2.35-0ubuntu3.6", src="glibc"),
    _f("CVE-3", "openssl", p=0.5, fixed="3.0.2-0ubuntu1.16"),
    _f("CVE-4", "curl", p=0.1, fixed="7.81.0-1ubuntu1.15"),
    _f("CVE-5", "vim", p=0.3, verdict="no_fix_yet"),                              # not removable
    _f("CVE-6", "zlib1g", p=None, fixed="1:1.2.11"),                              # unscored
]


def test_fix_plan_shares_sum_to_100_percent_and_group_by_source_package():
    plan = ds.fix_first_plan(FINDINGS)
    cmds = plan["commands"]
    assert [c["source_package"] for c in cmds] == ["glibc", "openssl", "curl"]
    assert cmds[0]["command"] == "apt-get install -y --only-upgrade libc-bin libc6"
    assert cmds[0]["risk"] == pytest.approx(1.2)          # CVE-1 counted once, not twice
    assert sum(c["share"] for c in cmds) == pytest.approx(1.0, abs=1e-3)
    assert cmds[-1]["cumulative"] == pytest.approx(1.0)
    assert plan["removable_risk"] == pytest.approx(1.8)
    assert plan["commands_for_80pct"] == 2                 # glibc 0.667, + openssl 0.944
    assert plan["not_removable"]["cves"] == 1 and plan["not_removable"]["risk"] == pytest.approx(0.3)
    assert plan["unscored_cves"] == ["CVE-6"]
    assert cmds[0]["kev_cves"] == 1 and cmds[0]["fixed_versions"] == ["2.35-0ubuntu3.4", "2.35-0ubuntu3.6"]


def test_fix_plan_uses_dnf_on_rpm_distros_and_is_empty_without_fixes():
    plan = ds.fix_first_plan([_f("CVE-9", "bash", p=0.4, fixed="5.1-6.el9", release="rhel:9")])
    assert plan["commands"][0]["command"] == "dnf upgrade -y bash"
    empty = ds.fix_first_plan([_f("CVE-5", "vim", p=0.3, verdict="no_fix_yet")])
    assert empty["commands"] == [] and empty["commands_for_80pct"] == 0


SNAP = {"taken_at": "2026-12-18T00:00:00+00:00",
        "services": [{"pid": 10, "port": 22, "protocol": 6, "address": "0.0.0.0"},
                     {"pid": 20, "port": 443, "protocol": 6, "address": "0.0.0.0"},
                     {"pid": 30, "port": 5432, "protocol": 6, "address": "127.0.0.1"}],
        "connections": [{"remote_ip": "10.0.0.5", "remote_port": 51000, "local_port": 443, "pid": 20},
                        {"remote_ip": "203.0.113.45", "remote_port": 4444, "local_port": 40000}],
        "users": [{"user": "alice", "tty": "pts/0", "host": "10.0.0.9"},
                  {"user": "bob", "tty": "pts/1", "host": "10.0.0.7"}],
        "processes": [{"pid": 10, "name": "sshd", "user": "root"},
                      {"pid": 20, "name": "nginx", "user": "www-data", "cmdline": "/usr/sbin/nginx"},
                      {"pid": 30, "name": "postgres", "user": "postgres"},
                      {"pid": 40, "name": "evil", "user": "bob", "cmdline": "/tmp/x/evil -c"}]}


def test_isolation_interrupts_every_service_connection_and_user():
    b = ds.blast_radius("network_isolate", {}, SNAP)
    assert b["complete"] and b["counts"] == {"services": 3, "connections": 2, "users": 2, "processes": 0}
    assert b["counts"]["services"] == b["of"]["services"] and b["counts"]["users"] == b["of"]["users"]
    assert {s["process"] for s in b["services"]} == {"sshd", "nginx", "postgres"}


def test_targeted_actions_list_exactly_what_they_touch():
    k = ds.blast_radius("process_kill", {"pid": 20}, SNAP)
    assert [s["port"] for s in k["services"]] == [443] and len(k["connections"]) == 1
    u = ds.blast_radius("user_disable", {"user": "bob"}, SNAP)
    assert [x["tty"] for x in u["users"]] == ["pts/1"] and [p["name"] for p in u["processes"]] == ["evil"]
    assert u["services"] == []
    q = ds.blast_radius("file_quarantine", {"path": "/tmp/x/evil"}, SNAP)
    assert [p["pid"] for p in q["processes"]] == [40]


def test_no_snapshot_is_reported_not_shown_as_empty():
    for snap in (None, {"services": [], "users": [], "connections": [], "processes": []}):
        b = ds.blast_radius("network_isolate", {}, snap)
        assert b["complete"] is False and "unknown" in b["note"]
    assert ds.blast_radius("reboot", {}, SNAP)["complete"] is False


TS = os.getenv("TS_TEST_DSN", "")


def _ts_up() -> bool:
    try:
        psycopg.connect(TS, connect_timeout=2).close()
        return True
    except Exception:
        return False


def _drop_telemetry():
    with psycopg.connect(TS, autocommit=True) as c:
        c.execute("DROP TABLE IF EXISTS telemetry_raw")


@pytest.mark.skipif(not (TS and _ts_up()), reason="needs vyrex_ts_test")
def test_latest_snapshot_reads_the_newest_osquery_snapshot_and_recent_events(request):
    host, agent = f"ds-{uuid.uuid4().hex[:6]}", f"agent-{uuid.uuid4().hex[:6]}"
    now = datetime.now(timezone.utc)
    rows = [  # an OLD snapshot that must be ignored, then the latest one
        (now - timedelta(hours=5), "osquery_result", {"query_name": "listening_ports", "snapshot": "old",
                                                      "columns": {"pid": 99, "port": 8080}}),
        (now - timedelta(hours=1), "osquery_result", {"query_name": "listening_ports", "snapshot": "new",
                                                      "columns": {"pid": 10, "port": 22}}),
        (now - timedelta(hours=1), "osquery_result", {"query_name": "listening_ports", "snapshot": "new",
                                                      "columns": {"pid": 20, "port": 443}}),
        (now - timedelta(hours=1), "osquery_result", {"query_name": "logged_in_users", "snapshot": "new",
                                                      "columns": {"user": "alice", "tty": "pts/0"}}),
        (now - timedelta(hours=2), "process_event", {"pid": 20, "name": "nginx", "user": "www-data", "action": "exec"}),
        (now - timedelta(hours=3), "network_flow", {"remote_ip": "10.0.0.5", "remote_port": 51000, "local_port": 443}),
        (now - timedelta(days=3), "network_flow", {"remote_ip": "198.51.100.1", "remote_port": 1, "local_port": 2}),
    ]
    with psycopg.connect(TS, autocommit=True) as c:
        c.execute("CREATE EXTENSION IF NOT EXISTS timescaledb")
        # The workers' suite uses this database next and must find no plain table with rows in it.
        if c.execute("SELECT to_regclass('telemetry_raw')").fetchone()[0] is None:
            request.addfinalizer(_drop_telemetry)
        c.execute("""CREATE TABLE IF NOT EXISTS telemetry_raw (
            ingested_at timestamptz NOT NULL, collected_at timestamptz NOT NULL,
            event_id uuid NOT NULL, agent_id text NOT NULL, host_id text NOT NULL,
            hostname text, kind text NOT NULL, stream_seq bigint, payload jsonb NOT NULL)""")
        for t, kind, p in rows:
            c.execute("INSERT INTO telemetry_raw VALUES (%s,%s,%s,%s,%s,%s,%s,NULL,%s)",
                      (t, t, uuid.uuid4(), agent, host, host, kind, json.dumps(p)))
    s = ds.latest_snapshot(host, TS)
    assert sorted(x["port"] for x in s["services"]) == [22, 443]          # the old snapshot is not mixed in
    assert [u["user"] for u in s["users"]] == ["alice"]
    assert [c["remote_ip"] for c in s["connections"]] == ["10.0.0.5"]     # 3-day-old flow is outside the window
    assert ds.latest_snapshot(agent, TS)["host_id"] == host               # an action names the agent
    b = ds.blast_radius("network_isolate", {}, s)
    assert b["counts"]["services"] == 2 and {s["process"] for s in b["services"]} == {None, "nginx"}
    assert ds.latest_snapshot("no-such-host", TS) is None


# --- A3 fleet plan and D4 dependents -------------------------------------------------------
def _on(host, cvss, *a, **k):
    return _f(*a, **k) | {"asset_id": host, "cvss_score": cvss}


def test_fleet_plan_groups_hosts_into_jobs_and_orders_by_risk_removed():
    rows = [_on("a", 5.0, "CVE-1", "libssl3", 0.9, fixed="2", src="openssl"),
            _on("b", 5.0, "CVE-1", "libssl3", 0.9, fixed="2", src="openssl"),
            _on("a", 9.8, "CVE-2", "vim", 0.01, fixed="3", src="vim"),
            _on("b", 9.8, "CVE-3", "nofix", 0.5)]
    p = ds.fleet_plan(rows, {"b": {"criticality": 0.9, "internet_exposed": True}})
    assert [(j["source_package"], j["host_count"]) for j in p["jobs"]] == [("openssl", 2), ("vim", 1)]
    assert p["jobs"][0]["hosts"][0]["host_id"] == "b"          # the critical host first
    assert p["jobs_for_80pct"] == 1 and p["not_removable_risk"] == 0.5
    assert p["host_changes_for_80pct"] == {"this_order": 2, "highest_cvss_first": 3}
    assert abs(p["jobs"][-1]["cumulative"] - 1) < 1e-9


def test_fleet_plan_of_nothing():
    p = ds.fleet_plan([], {})
    assert p["jobs"] == [] and p["jobs_for_80pct"] == 0


def test_dependents_direct_indirect_and_uses():
    e = {"observations": 3, "last_seen": None}
    edges = {("web", "db", 5432): e, ("web", "db", 22): e, ("lb", "web", 443): e, ("db", "backup", 873): e, ("x", "y", 1): e}
    d = ds.dependents("db", edges, {"web": {"criticality": 0.9, "business_service": "shop"}})
    assert d["used_by"] == [{"host_id": "web", "ports": [22, 5432], "observations": 6, "last_seen": None,
                             "criticality": 0.9, "business_service": "shop"}]
    assert [u["host_id"] for u in d["uses"]] == ["backup"] and d["indirectly_affected"] == ["lb"]


def test_dependents_survive_a_loop():
    e = {"observations": 1, "last_seen": None}
    assert ds.dependents("a", {("a", "b", 1): e, ("b", "a", 2): e}, {})["indirectly_affected"] == []


def test_the_endpoints_run_on_the_real_schema():
    import asyncio

    from fastapi import HTTPException

    from app import db
    from app.routers import decision
    from tests.test_investigations import _db_available
    if not _db_available():
        pytest.skip("no Postgres available")
    host = f"plan-{uuid.uuid4().hex[:8]}"

    async def go():
        await db.execute("ALTER TABLE assets ADD COLUMN IF NOT EXISTS criticality numeric")
        await db.execute("ALTER TABLE findings ADD COLUMN IF NOT EXISTS exploit_pred real")
        await db.execute("INSERT INTO assets (host_id, hostname) VALUES (%s,%s)", (host, host))
        await db.execute("INSERT INTO findings (dedup_key, domain, asset_id, title, cve_id, package_name, kev, evidence) VALUES "
                         "(%s,'system',%s,'t','CVE-1999-2','zz',true,'{\"fixed_version\": \"9\"}')", (host, host))
        try:
            plan = await decision.site_fix_plan(200)
            dep = await decision.host_dependents(host, 7)
            with pytest.raises(HTTPException):
                await decision.host_dependents("no-such-host", 7)
        finally:
            await db.execute("DELETE FROM findings WHERE asset_id=%s", (host,))
            await db.execute("DELETE FROM assets WHERE host_id=%s", (host,))
        return plan, dep
    plan, dep = asyncio.run(go())
    assert host in {h["host_id"] for j in plan["jobs"] for h in j["hosts"]}
    assert dep["available"] in (True, False) and (dep["available"] or dep["reason"])


def test_model_drift_reports_a_missing_and_a_present_history():
    import asyncio

    from app import db
    from app.routers import risk
    from tests.test_investigations import _db_available
    if not _db_available():
        pytest.skip("no Postgres available")

    async def go():
        before = await risk.model_drift()
        await db.execute("CREATE TABLE IF NOT EXISTS model_drift (id bigserial PRIMARY KEY, model text, run_at timestamptz DEFAULT now(), "
                         "data_date date, n bigint, is_reference boolean, histograms jsonb, features jsonb, worst_psi numeric, status text)")
        await db.execute("INSERT INTO model_drift (model, n, is_reference, features, worst_psi, status) VALUES "
                         "('v3', 5, false, '[{\"feature\": \"epss\", \"psi\": 0.4}]', 0.4, 'alert')")
        return before, await risk.model_drift()
    before, after = asyncio.run(go())
    assert before["available"] in (False, True) and after["status"] == "alert" and after["features"][0]["feature"] == "epss"
