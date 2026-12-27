"""Wazuh's CIS results: one line per question, a second opinion where both looked, no flood."""
from __future__ import annotations

import json
import os
import uuid

import psycopg
import pytest

import compliance
import db
import wazuh
from compliance import FAIL, NA, PASS, State

DSN = os.environ.get("EV_TEST_DSN", "")


def check(cid, title, result, cis="9.9.9"):
    return {"scan_type": "cis_sca", "check_id": cid, "policy_id": "cis_ubuntu24-04", "policy": "CIS Ubuntu 24.04", "title": title, "result": result, "cis": [cis], "rationale": "why"}


def own(pkgs=(), observed=True, complete=True):
    return compliance.evaluate_asset(State(os={"name": "Ubuntu", "version": "24.04"} if observed else {}, pkg_names=set(pkgs), kernel=None, listening=[], users=[],
                                           inventory_complete=complete, observed=observed))


def by_rule(results):
    out = {r["rule_id"]: r for r in results}
    assert len(out) == len(results), "one line per question"
    return out


def test_a_question_we_could_not_answer_is_answered_by_wazuh():
    res, found = wazuh.assess("h", [check(1, "Ensure sshd PermitRootLogin is disabled.", "failed", "5.1.20"), check(2, "Ensure auditd is installed.", "passed")], own(observed=False, complete=False))
    r = by_rule(res)
    assert r["CIS-5.2.7"]["status"] == FAIL and r["CIS-5.2.7"]["evidence"]["source"] == "wazuh"
    assert r["CIS-4.1.1"]["status"] == PASS and not found
    assert r["ORG-POL-002"]["status"] == NA


def test_our_own_answer_stays_and_a_second_opinion_joins_our_finding():
    import domains
    res, found = wazuh.assess("h", [check(7, "Ensure auditd packages are installed.", "failed", "6.2.1.1")], own(pkgs={"bash"}))
    assert by_rule(res)["CIS-4.1.1"]["evidence"].get("source") is None
    mine = next(f for f in domains.assess_system("h", {"bash"}, None, True) if f["rule_id"] == "sys.auditd_missing")
    assert [f["rule_id"] for f in found] == ["sys.auditd_missing"]
    assert found[0]["dedup_key"] == mine["dedup_key"] and found[0]["fingerprint"] != mine["fingerprint"] and found[0]["source_tool"] == "wazuh"


def test_the_other_checks_are_lines_and_not_findings():
    many = [check(100 + i, f"Ensure thing {i} is configured.", "failed" if i % 2 else "not applicable", f"1.{i}") for i in range(190)]
    res, found = wazuh.assess("h", many, own(pkgs={"auditd"}))
    r = by_rule(res)
    assert not found and len(r) == 190 + len(compliance.RULES)
    assert r["WZ-cis_ubuntu24-04-101"]["status"] == FAIL and r["WZ-cis_ubuntu24-04-101"]["benchmark"] == "Wazuh CIS Ubuntu 24.04 §1.1"
    assert r["WZ-cis_ubuntu24-04-100"]["status"] == NA


def test_a_title_about_something_else_is_not_taken_for_ours():
    for t in ("Ensure auditd service is enabled and active.", "Ensure audit_backlog_limit is sufficient.", "Ensure permissions on /etc/passwd- are configured.", "Ensure ip6tables firewall rules exist for all open ports."):
        assert wazuh._same(t) is None, t


@pytest.mark.skipif(not DSN, reason="needs EV_TEST_DSN (scripts/test-live.sh enrichment)")
def test_from_the_event_store_to_a_closed_finding():
    host = "wz-" + uuid.uuid4().hex[:8]
    c = psycopg.connect(DSN, autocommit=True)
    try:
        db.ensure_schema(c)
        c.execute("CREATE TABLE IF NOT EXISTS telemetry_raw (ingested_at timestamptz, collected_at timestamptz, event_id uuid, agent_id text, host_id text, hostname text, kind text, stream_seq bigint, payload jsonb)")

        def told(result, ago):
            c.execute("INSERT INTO telemetry_raw (ingested_at, collected_at, host_id, kind, payload) VALUES (now() - %s::interval, now(), %s, 'scan_finding', %s)",
                      (ago, host, json.dumps(check(3, "Ensure auditd is installed.", result))))
        told("passed", "2 hours")
        told("failed", "1 hour")
        db.upsert_asset(c, host, host, None, None, None)
        assert [x["result"] for x in wazuh.checks_for(c, host)] == ["failed"]          # the newest counts
        assert db.answered(c, host) is False
        _, found = wazuh.assess(host, wazuh.checks_for(c, host), own(observed=False, complete=False))
        db.upsert_findings(c, found)
        assert wazuh.close_passed(c, host, found, "r1") == 0
        told("passed", "1 minute")
        _, found = wazuh.assess(host, wazuh.checks_for(c, host), own(observed=False, complete=False))
        assert wazuh.close_passed(c, host, found, "r2") == 1
        assert c.execute("SELECT triage_status FROM findings WHERE asset_id = %s", (host,)).fetchall() == [("resolved",)]
    finally:
        c.execute("DELETE FROM telemetry_raw WHERE host_id = %s", (host,))
        c.execute("DELETE FROM findings WHERE asset_id = %s", (host,))
        c.execute("DELETE FROM assets WHERE host_id = %s", (host,))
        c.close()
