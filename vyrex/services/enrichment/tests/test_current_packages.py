"""Which package versions get assessed (db.packages_for) and what happens to findings the
distro has since cleared (db.mark_distro_fixed).

Before: packages_for returned every (name, version) seen in two days. A host patched
this morning was assessed at BOTH versions until the old one aged out, so the patch did
not clear the finding for two days.

DB-backed, on the throwaway database in EV_TEST_DSN (scripts/test-live.sh enrichment);
a minimal telemetry_raw is created there. Skipped otherwise.
"""
from __future__ import annotations

import json
import os
import uuid

import psycopg
import pytest
from psycopg.types.json import Jsonb

import db
import domains

DSN = os.environ.get("EV_TEST_DSN", "")
pytestmark = pytest.mark.skipif(not DSN, reason="needs EV_TEST_DSN (scripts/test-live.sh enrichment)")


@pytest.fixture()
def conn():
    c = psycopg.connect(DSN, autocommit=True)
    c.execute("""CREATE TABLE IF NOT EXISTS telemetry_raw (
                   host_id text, hostname text, kind text, payload jsonb,
                   ingested_at timestamptz DEFAULT now())""")
    yield c
    c.close()


def _ship(c, host, rows, snapshot=None, age="0 minutes"):
    for r in rows:
        p = {"query_name": "deb_packages", "columns": r}
        if snapshot:
            p.update(snapshot=snapshot, snapshot_rows=len(rows))
        c.execute("INSERT INTO telemetry_raw (host_id, kind, payload, ingested_at) "
                  "VALUES (%s, 'osquery_result', %s, now() - %s::interval)", (host, Jsonb(p), age))


def _versions(c, host):
    return {p["name"]: p["version"] for p in db.packages_for(c, host)}


def test_an_upgrade_replaces_the_old_version_at_once(conn):
    h = f"h-{uuid.uuid4().hex[:8]}"
    _ship(conn, h, [{"name": "libc6", "version": "2.36-9+deb12u1"}, {"name": "bash", "version": "5.2.15-2"}],
          snapshot="s1", age="3 hours")
    _ship(conn, h, [{"name": "libc6", "version": "2.36-9+deb12u14"}, {"name": "bash", "version": "5.2.15-2"}],
          snapshot="s2", age="1 hour")
    got = db.packages_for(conn, h)
    assert sorted((p["name"], p["version"]) for p in got) == [("bash", "5.2.15-2"), ("libc6", "2.36-9+deb12u14")]


def test_a_partly_delivered_snapshot_is_not_read_as_packages_removed(conn):
    h = f"h-{uuid.uuid4().hex[:8]}"
    full = [{"name": f"p{i}", "version": "1"} for i in range(5)]
    _ship(conn, h, full, snapshot="complete", age="2 hours")
    # newest run says it has 5 rows, but only 2 arrived (so far)
    for r in full[:2]:
        conn.execute("INSERT INTO telemetry_raw (host_id, kind, payload) VALUES (%s, 'osquery_result', %s)",
                     (h, Jsonb({"query_name": "deb_packages", "columns": {**r, "version": "2"},
                                "snapshot": "partial", "snapshot_rows": 5})))
    assert _versions(conn, h) == {f"p{i}": "1" for i in range(5)}


def test_telemetry_from_older_agents_uses_the_newest_version_per_package(conn):
    h = f"h-{uuid.uuid4().hex[:8]}"
    _ship(conn, h, [{"name": "openssl", "version": "3.0.2-0ubuntu1.8"}], age="5 hours")
    _ship(conn, h, [{"name": "openssl", "version": "3.0.2-0ubuntu1.15"}], age="1 hour")
    assert _versions(conn, h) == {"openssl": "3.0.2-0ubuntu1.15"}


def test_the_source_package_is_passed_through(conn):
    h = f"h-{uuid.uuid4().hex[:8]}"
    _ship(conn, h, [{"name": "bash", "version": "5.2.15-2+b13", "source": "bash (5.2.15-2)"}], snapshot="s")
    assert db.packages_for(conn, h)[0]["source"] == "bash (5.2.15-2)"


def test_an_existing_finding_the_distro_cleared_gets_the_verdict_but_keeps_its_status(conn):
    db.ensure_schema(conn)
    h = f"h-{uuid.uuid4().hex[:8]}"
    db.upsert_asset(conn, h, h, None, None, None)
    f = domains._finding(h, "application", "CVE-2023-4911", title="t", severity="HIGH",
                         cve_id="CVE-2023-4911", package_name="libc6", package_version="2.36-9+deb12u14",
                         evidence={"matched": "glibc 2.36 in [2.34, 2.39)"})
    db.upsert_findings(conn, [f])
    gone = [{"fingerprint": f["fingerprint"], "verdict": "fixed_in_distro", "release": "debian:bookworm",
             "source_package": "glibc", "installed": "2.36-9+deb12u14", "fixed_version": "2.36-9+deb12u3",
             "why": "fixed"}]
    assert db.mark_distro_fixed(conn, gone) == 1
    assert db.mark_distro_fixed(conn, gone) == 0, "noted once, not on every run"
    row = conn.execute("SELECT status, evidence FROM findings WHERE fingerprint=%s", (f["fingerprint"],)).fetchone()
    assert row[0] == "open", "status is the analyst's call"
    assert row[1]["superseded_by_distro"] is True and row[1]["distro"]["fixed_version"] == "2.36-9+deb12u3"
    assert row[1]["matched"], "the original evidence is kept"


def test_only_a_whole_snapshot_counts_as_a_complete_inventory(conn):
    h = f"h-{uuid.uuid4().hex[:8]}"
    _ship(conn, h, [{"name": "openssl", "version": "3.0.2-0ubuntu1.15"}])      # legacy rows
    assert db.inventory_for(conn, h)[1] is False
    _ship(conn, h, [{"name": "openssl", "version": "1"}, {"name": "bash", "version": "1"}], snapshot="s")
    pk, complete = db.inventory_for(conn, h)
    assert complete and len(pk) == 2


def _f(h, cve, pkg):
    return domains._finding(h, "application", cve, title=f"{cve} in {pkg}", severity="HIGH", cve_id=cve,
                            package_name=pkg, package_version="1", evidence={"m": 1})


def test_findings_no_longer_detected_close_and_reopen_on_regression_but_analyst_status_is_kept(conn):
    db.ensure_schema(conn)
    h = f"h-{uuid.uuid4().hex[:8]}"
    db.upsert_asset(conn, h, h, None, None, None)
    a, b, c = _f(h, "CVE-A", "pa"), _f(h, "CVE-B", "pb"), _f(h, "CVE-C", "pc")
    db.upsert_findings(conn, [a, b, c])
    conn.execute("UPDATE findings SET triage_status='risk_accepted' WHERE fingerprint=%s", (c["fingerprint"],))
    assert db.auto_resolve(conn, h, {a["fingerprint"]}, "run-1") == 1, "only B: A still seen, C is the analyst's"
    st = dict(conn.execute("SELECT package_name, triage_status FROM findings WHERE asset_id=%s", (h,)).fetchall())
    assert st == {"pa": "open", "pb": "resolved", "pc": "risk_accepted"}
    db.upsert_findings(conn, [b])                      # B detected again: a regression
    assert conn.execute("SELECT triage_status FROM findings WHERE fingerprint=%s",
                        (b["fingerprint"],)).fetchone()[0] == "open"
    conn.execute("UPDATE findings SET triage_status='resolved' WHERE fingerprint=%s", (a["fingerprint"],))
    db.upsert_findings(conn, [a])                      # resolved by a HUMAN stays resolved
    assert conn.execute("SELECT triage_status FROM findings WHERE fingerprint=%s",
                        (a["fingerprint"],)).fetchone()[0] == "resolved"


def test_only_the_newest_run_of_a_query_counts(conn):
    """A telnet port that was closed an hour ago must not fail compliance for two days."""
    conn.execute("ALTER TABLE telemetry_raw ADD COLUMN IF NOT EXISTS collected_at timestamptz")
    for ago, port in ((60, "23"), (60, "22"), (0, "22"), (0, "443")):
        conn.execute("""INSERT INTO telemetry_raw (host_id, kind, payload, ingested_at, collected_at)
                        VALUES ('ports-1', 'osquery_result', %s, now() - make_interval(mins => %s), now() - make_interval(mins => %s))""",
                     (json.dumps({"query_name": "listening_ports", "columns": {"port": port}}), ago, ago))
    assert sorted(r["port"] for r in db.osquery_latest(conn, "ports-1", "listening_ports")) == ["22", "443"]
    assert db.osquery_latest(conn, "ports-1", "logged_in_users") == []
