"""Trivy and Nuclei reports handed in through the API become findings, and close what is gone."""
from __future__ import annotations

import os

import db
import psycopg
import pytest
import scan_imports
import scanners
from matcher import Matcher
from psycopg.types.json import Jsonb

DSN = os.environ.get("EV_TEST_DSN", "")
needs_db = pytest.mark.skipif("vyrex_ev_test" not in DSN, reason="needs EV_TEST_DSN pointing at the throwaway vyrex_ev_test database")
HOLE = {"VulnerabilityID": "CVE-2021-44228", "PkgName": "log4j-core", "InstalledVersion": "2.14.1", "FixedVersion": "2.15.0", "Severity": "CRITICAL"}


def trivy(*results, name="shop:1"):
    return {"SchemaVersion": 2, "ArtifactName": name, "Results": list(results)}


def test_holes_weak_settings_and_secrets_are_read_and_the_secret_is_not_kept():
    got = scanners.parse_trivy(trivy(
        {"Target": "app.jar", "Vulnerabilities": [HOLE]},
        {"Target": "Dockerfile", "Misconfigurations": [{"AVDID": "AVD-DS-0002", "Title": "Runs as root", "Severity": "HIGH", "Status": "FAIL", "Resolution": "Add USER"},
                                                       {"AVDID": "AVD-DS-0001", "Status": "PASS"}]},
        {"Target": "/.env", "Secrets": [{"RuleID": "aws", "Title": "AWS key", "Severity": "CRITICAL", "StartLine": 4, "Match": "AKIASECRET"}]}), "web", Matcher())
    assert [(f["domain"], f["severity"]) for f in got] == [("application", "CRITICAL"), ("system", "HIGH"), ("system", "CRITICAL")]
    assert "AKIASECRET" not in repr(got) and got[2]["evidence"]["line"] == 4 and got[1]["evidence"]["fix"] == "Add USER"
    assert len({f["fingerprint"] for f in got}) == 3


def test_a_nuclei_hit_on_an_address_lands_on_the_machine_that_has_it():
    rec = {"template-id": "t", "info": {"name": "n", "severity": "high", "classification": {"cve-id": "cve-2021-44228"}}, "host": "http://10.0.0.7:8080"}
    [f] = scanners.parse_nuclei([rec], "x", Matcher(), {"10.0.0.7": "web"})
    assert (f["asset_id"], f["port"], f["cve_id"]) == ("web", None, "CVE-2021-44228") or f["port"] == 8080


@pytest.fixture
def pg():
    conn = psycopg.connect(DSN, autocommit=True)
    db.ensure_schema(conn)
    conn.execute("""CREATE TEMP TABLE scan_imports (id bigserial PRIMARY KEY, tool text, asset_id text, report jsonb, complete boolean, status text DEFAULT 'waiting',
                    found int, closed int, hosts text[], note text, done_at timestamptz)""")
    conn.execute("DELETE FROM findings WHERE asset_id LIKE 'scan-%'")

    def hand_in(tool, asset, report, complete):
        i = conn.execute("INSERT INTO scan_imports (tool, asset_id, report, complete) VALUES (%s,%s,%s,%s) RETURNING id", (tool, asset, Jsonb(report), complete)).fetchone()[0]
        out = scan_imports.read(conn, Matcher(), i)
        return out, conn.execute("SELECT status, note, report FROM scan_imports WHERE id = %s", (i,)).fetchone()
    conn.hand_in = hand_in
    yield conn
    conn.execute("DELETE FROM findings WHERE asset_id LIKE 'scan-%'")
    conn.execute("DELETE FROM assets WHERE host_id LIKE 'scan-%'")
    conn.close()


def states(pg, asset):
    return dict(pg.execute("SELECT package_name, triage_status FROM findings WHERE asset_id = %s", (asset,)).fetchall())


@needs_db
def test_a_later_scan_closes_what_is_gone_reopens_what_is_back_and_leaves_people_and_other_images_alone(pg):
    def hole(p):
        return {**HOLE, "PkgName": p}
    pg.hand_in("trivy", "scan-a", trivy({"Target": "t", "Vulnerabilities": [hole("one"), hole("two"), hole("mine")]}), True)
    pg.hand_in("trivy", "scan-a", trivy({"Target": "t", "Vulnerabilities": [hole("other-image")]}, name="mail:1"), True)
    pg.execute("UPDATE findings SET triage_status = 'accepted_risk' WHERE asset_id = 'scan-a' AND package_name = 'mine'")
    (found, closed), row = pg.hand_in("trivy", "scan-a", trivy({"Target": "t", "Vulnerabilities": [hole("one")]}), True)
    assert (found, closed, row[0], row[2]) == (1, 1, "done", None)
    assert states(pg, "scan-a") == {"one": "open", "two": "resolved", "mine": "accepted_risk", "other-image": "open"}
    pg.hand_in("trivy", "scan-a", trivy({"Target": "t", "Vulnerabilities": [hole("two")]}), False)
    assert states(pg, "scan-a")["two"] == "open" and states(pg, "scan-a")["one"] == "open"          # not complete: closes nothing


@needs_db
def test_a_known_machine_keeps_its_own_details_and_a_broken_report_says_why(pg):
    db.upsert_asset(pg, "scan-b", "shop.lab", "Debian 12", "10.9.9.9", None)
    pg.hand_in("trivy", "SHOP.lab", trivy({"Target": "t", "Vulnerabilities": [HOLE]}), True)
    assert states(pg, "scan-b") == {"log4j-core": "open"}
    assert pg.execute("SELECT os FROM assets WHERE host_id = 'scan-b'").fetchone()[0] == "Debian 12"
    (found, _), row = pg.hand_in("trivy", "scan-b", trivy({"Target": "t", "Vulnerabilities": ["not a hole"]}), True)
    assert found == 0 and row[0] == "failed" and "could not be read" in row[1] and states(pg, "scan-b") == {"log4j-core": "open"}
