"""The detection rules page, the watch list, attribution, report numbers, and a request's target.

The rules page used to be a list nobody read, with invented hit counts; attribution named an actor
for every finding of a technique; reports counted closed findings as open.
"""
from __future__ import annotations

import asyncio
import json
import uuid

import pytest
from fastapi import HTTPException
from test_duty import finding, go, host, pytestmark, x  # noqa: F401

from app import receipts, ruletext
from app.ask import match
from app.routers import detrules as D
from app.routers import intel as N
from app.routers import reports as R
from app.routers import response as RS


@pytest.mark.parametrize("line, part", [
    ('CommandLine contains "/dev/tcp/"', "CommandLine|contains"),
    ('CommandLine contains "/tmp/xmrig" and not User is backup', "not"),
])
def test_one_line_becomes_a_sigma_rule(line, part):
    assert part in ruletext.to_sigma("n", "T1059", "high", line)


@pytest.mark.parametrize("bad", ["", "garbage that is not a rule", 'Nonsense contains "x"', "CommandLine contains", "title: x\nlevel: high"])
def test_a_rule_that_cannot_run_is_refused_when_it_is_written(bad):
    with pytest.raises(HTTPException) as e:
        go(D.create_rule(D.RuleIn(name=f"r-{uuid.uuid4().hex[:6]}", severity="high", logic=bad), who="ann"))
    assert e.value.status_code == 400 and "cannot run" in e.value.detail


def test_a_site_rule_shows_its_real_state_and_real_hits(host):  # noqa: F811
    r = go(D.create_rule(D.RuleIn(name=f"r-{uuid.uuid4().hex[:6]}", severity="high", logic='CommandLine contains "/tmp/xmrig"'), who="ann"))
    try:
        mine = lambda: next(q for q in go(D.list_rules()) if q["id"] == r["id"])      # noqa: E731
        assert (mine()["state"], mine()["hits"]) == ("waiting", 0)
        x("UPDATE detection_rules SET state = 'running' WHERE id = %s", r["id"])      # as the worker does
        finding(host, f"sigma.site.{r['id']}", ev={"rule_file": f"site/{r['id']}"})
        assert (mine()["state"], mine()["hits"], mine()["hosts"]) == ("running", 1, 1)
        go(D.patch_rule(r["id"], D.RulePatch(severity="low")))
        assert mine()["state"] == "waiting", "a changed rule waits for the worker again"
    finally:
        go(D.delete_rule(r["id"]))


def test_a_shipped_rule_is_switched_off_with_a_reason_and_on_again():
    f = f"vyrex/test/{uuid.uuid4().hex[:8]}.yml"
    x("INSERT INTO sensor_rules (file, title, level) VALUES (%s, 'T', 'high')", f)
    try:
        with pytest.raises(HTTPException):
            go(D.patch_shipped(D.ShippedPatch(file=f, enabled=False), who="ann"))
        go(D.patch_shipped(D.ShippedPatch(file=f, enabled=False, reason="noisy here"), who="ann"))
        row = next(q for q in go(D.list_rules()) if q["file"] == f)
        assert (row["state"], row["state_why"], row["created_by"]) == ("off", "noisy here", "ann")
        go(D.patch_shipped(D.ShippedPatch(file=f, enabled=True), who="ann"))
        assert next(q for q in go(D.list_rules()) if q["file"] == f)["state"] == "running"
    finally:
        x("DELETE FROM sensor_rules WHERE file = %s", f)
        x("DELETE FROM rule_overrides WHERE file = %s", f)


# ---------------------------------------------------------------------------------- watch list ---
@pytest.mark.parametrize("given, want", [
    ("198.51.100.7", ("ip", "198.51.100.7")), ("hxxps://Evil[.]Example/path?x=1", ("domain", "evil.example")), ("2001:DB8::1", ("ip", "2001:db8::1")),
    ("A" * 64, ("hash", "a" * 64)), ("127.0.0.1", None), ("0.0.0.0", None), ("not a thing", None), ("localhost", None), ("d41d8cd98f00b204e9800998ecf8427e", None)])
def test_what_can_be_watched_for(given, want):
    if want:
        assert N._kind(given) == want
    else:
        with pytest.raises(HTTPException):
            N._kind(given)


def test_the_watch_list_keeps_shows_and_forgets():
    ip = f"198.51.100.{int(uuid.uuid4().hex[:2], 16) % 250 + 1}"
    go(N.add_watch(N.WatchIn(value=ip, reason="seen in a report"), who="ann"))
    try:
        w = next(q for q in go(N.watchlist()) if q["value"] == ip)
        assert (w["active"], w["severity"], w["added_by"], w["sightings"] >= 0) == (True, "high", "ann", True)
        with pytest.raises(HTTPException):
            go(N.add_watch(N.WatchIn(value=ip, expires_at="2020-01-01T00:00:00Z"), who="ann"))
    finally:
        go(N.remove_watch(ip))
    with pytest.raises(HTTPException):
        go(N.remove_watch(ip))


# --------------------------------------------------------------------------------- attribution ---
def test_nobody_is_blamed_without_a_source():
    for t in ("T1190", "T1071.001", "T1059"):
        a = N._attribute({"attack": t, "cve_id": "CVE-2023-34362", "threat_intel": {"indicator": "198.51.100.9", "tags": ["tlp:amber"]}})
        assert (a["malware"], a["actor"], a["basis"]) == (None, None, None), "a technique says how, never who"
    assert N._attribute({"cve_id": "CVE-2021-44228"})["malware"] == "Log4Shell"
    a = N._attribute({"threat_intel": {"indicator": "x", "list": "MISP", "tags": ['misp-galaxy:threat-actor="APT29"', 'misp-galaxy:mitre-malware="SUNBURST - S0559"']}})
    assert (a["actor"], a["malware"]) == ("APT29", "SUNBURST") and "MISP" in a["basis"]


# -------------------------------------------------------------------------------------- reports ---
def test_a_closed_finding_is_not_counted_as_open_and_an_exploited_hole_costs_points(host):  # noqa: F811
    async def numbers():
        c = await R._executive_content()
        r = await receipts.values(["queue.findings", "posture.score"]) if hasattr(receipts, "values") else None
        return c["kpis"]["open_findings"], c["posture_score"], r
    x("UPDATE findings SET triage_status = 'resolved', triaged_at = now() + interval '1 day' WHERE kev OR risk_score >= 60")
    n, score, _ = go(numbers())
    f = finding(host, "vuln.x", "CRITICAL", "trivy", cve_id="CVE-2023-34362", kev=True, risk_score=45)
    n2, score2, _ = go(numbers())
    assert (n2, score2) == (n + 1, score - 8), "a hole attackers use costs points whatever its score"
    x("UPDATE findings SET triage_status = 'mitigated' WHERE id = %s", f)
    assert go(numbers())[:2] == (n, score)


def test_the_signed_numbers_agree_with_the_report(host, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(receipts, "KEY_PATH", str(tmp_path / "receipt.key"))
    receipts._new_key(str(tmp_path / "receipt.key"))
    finding(host, "vuln.x", "CRITICAL", "trivy", cve_id="CVE-2023-34362", kev=True, risk_score=45)
    plain = go(R._executive_content())
    signed = go(receipts.attach(json.loads(json.dumps(plain, default=R._jsonable)), "executive"))
    for k in ("open_findings", "kev", "critical", "high", "exploit_available"):
        assert signed["kpis"][k] == plain["kpis"][k], k
    assert signed["posture_score"] == plain["posture_score"]


# ----------------------------------------------------------------------------------------- ask ---
@pytest.mark.parametrize("q, cve", [("which hosts have log4shell?", "CVE-2021-44228"), ("are we affected by looney tunables?", "CVE-2023-4911")])
def test_a_vulnerability_is_known_by_its_nickname(q, cve):
    assert match.parse(q, {}).slots.get("cve") == cve


# ------------------------------------------------------------------------ a request that can work ---
@pytest.mark.parametrize("kind, params", [("process_kill", {}), ("process_kill", {"pid": 1}), ("process_kill", {"pid": True}), ("process_kill", {"pid": "abc"}),
                                          ("file_quarantine", {"path": "etc/passwd"}), ("file_quarantine", {"path": "/etc/../x"}), ("file_quarantine", {"path": "/"}),
                                          ("user_disable", {"username": "games"}), ("user_disable", {"user": "-R"}), ("service_restart", {"service": "/x"})])
def test_a_request_that_could_never_work_is_refused_before_two_people_approve_it(kind, params):
    with pytest.raises(HTTPException) as e:
        RS._target(kind, params)
    assert e.value.status_code == 400
    assert RS._target("process_kill", {"pid": "77"}) == {"pid": 77}
    assert asyncio is not None
