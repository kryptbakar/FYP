"""The promises written on the VYREX Command Center canvas, checked.

    python3 -m pytest deploy/n8n/tests -q
"""
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

N8N = Path(__file__).resolve().parents[1]
ROOT = N8N.parents[1]
sys.path.insert(0, str(N8N))
import build_command_center as bcc  # noqa: E402

WF = bcc.build()
NODES = {n["name"]: n for n in WF["nodes"]}
CALLS = [n for n in WF["nodes"] if n["type"].endswith(("httpRequest", "httpRequestTool"))]


def test_the_layout_has_no_loose_wire_overlap_or_stray_node():
    assert bcc.check() == []


def test_the_committed_canvas_is_what_the_script_builds():
    assert json.loads(bcc.OUT.read_text(encoding="utf-8")) == json.loads(json.dumps(WF)), "run build_command_center.py"


def test_every_address_is_local():
    for n in CALLS:
        assert re.match(r"=\{\{ \$env\.(VYREX_API|CHAT_WEBHOOK_URL) \}\}", n["parameters"]["url"]), n["name"]
    text = json.dumps([n["parameters"] for n in WF["nodes"] if not n["type"].endswith("stickyNote")])
    assert not re.findall(r"https?://", text)


def test_it_can_ask_for_containment_but_never_approve_or_undo_it():
    writes = {re.sub(r"\{\{.*?\}\}", "*", n["parameters"]["url"]).split("?")[0].replace("=*", "")
              for n in CALLS if n["parameters"].get("method") == "POST"}
    assert writes == {"/investigations", "/incidents", "/incidents/*/actions", "/incidents/*/tasks", "/incidents/*/observables/auto",
                      "/hunts", "/ask", "/reports", "/posture/snapshot", "/notifications/refresh", ""}, "a new write needs a decision"
    assert {n["parameters"].get("method", "GET") for n in CALLS} == {"GET", "POST"}
    ask = [n for n in CALLS if "/actions'" in n["parameters"]["url"] or n["parameters"]["url"].endswith("/actions")]
    assert {n["name"] for n in ask if n["parameters"].get("method") == "POST"} == {"Request Isolation"}


def test_containment_is_reached_only_through_the_duty_lead():
    into = {}
    for a, kinds in WF["connections"].items():
        for i, outs in enumerate(kinds.get("main", [])):
            for t in outs:
                into.setdefault(t["node"], set()).add((a, i))
    assert into["Contain And Fix"] == {("Approved?", 0)} and into["Approved?"] == {("Ask Duty Lead", 0)}
    assert into["Request Isolation"] == {("Preview Impact", 0)} and into["Preview Impact"] == {("Contain?", 0)}
    contain = [n["name"] for n in WF["nodes"] if "contain: true" in str(n["parameters"].get("jsonOutput"))]
    assert contain == ["Contain And Fix"]


def test_every_call_exists_in_the_api():
    known = {("GET", "/health/ready")}
    for f in (ROOT / "services/api/app/routers").glob("*.py"):
        src = f.read_text(encoding="utf-8")
        prefix = (re.search(r'APIRouter\([^)]*prefix="([^"]*)"', src) or [0, ""])[1]
        known |= {(m.upper(), re.sub(r"\{[^}]*\}", "*", prefix + p)) for m, p in re.findall(r'@router\.(get|post)\(\s*"([^"]*)"', src)}
    for n in CALLS:
        if "VYREX_API" not in n["parameters"]["url"]:
            continue
        path = re.sub(r"\{\{.*?\}\}", "*", n["parameters"]["url"].removeprefix("={{ $env.VYREX_API }}")).split("?")[0]
        method = n["parameters"].get("method", "GET")
        assert any(m == method and re.fullmatch(re.escape(k).replace(r"\*", "[^/]+"), path) for m, k in known), f"{n['name']}: {path}"


def test_ai_text_always_meets_a_guard_before_anyone_reads_it():
    writers = [n["name"] for n in WF["nodes"] if n["type"].endswith((".agent", ".chainLlm"))]
    assert len(writers) == 3
    for w in writers:
        assert [t["node"].endswith("Guard") for t in WF["connections"][w]["main"][0]] == [True], w


def lead_case(**situation):
    """Runs the real code of 'Choose Lead Case' on a made-up situation."""
    base = {"api_ok": True, "known": {"3": 7}, "source": "demo", "host": None, "finding_id": None, "patrol_min_risk": 40, "ranked": [
        {"id": 1, "asset_id": None, "risk_score": "90", "title": "no host"}, {"id": 2, "asset_id": "web-01", "risk_score": "80", "title": "a <img src=x> title"},
        {"id": 3, "asset_id": "db-01", "risk_score": "70", "title": "open already"}, {"id": 4, "asset_id": "pc-01", "risk_score": "20", "title": "low"}]}
    js = ("const $input = { first: () => ({ json: " + json.dumps(base | situation) + " }) }, $getWorkflowStaticData = () => ({});\n"
          "console.log(JSON.stringify((() => {" + NODES["Choose Lead Case"]["parameters"]["jsCode"] + "})()))")
    return json.loads(subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout)[0]["json"]


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_the_chat_never_lets_the_model_say_that_nothing_was_found():
    """llama3.2:3b picked the wrong tool and said no host has CVE-2021-44228. Nine had."""
    def guard(text, seen="web-01"):
        js = ("const $json = " + json.dumps({"output": text, "intermediateSteps": [{"observation": seen}]}) + ", $ = () => ({ first: () => ({ json: { chatInput: 'q' } }) });\n"
              "console.log(JSON.stringify((() => {" + NODES["Answer Guard"]["parameters"]["jsCode"] + "})()))")
        return json.loads(subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout)[0]["json"]
    assert guard("The tool was unable to find any hosts that have that flaw.")["blocked"]
    assert guard("There are no results for this machine.")["blocked"]
    assert not guard("A reverse shell is a connection from the victim back to the attacker.")["blocked"]
    assert WF["connections"]["Chat With The SOC"]["main"][0][0]["node"] == "Ask VYREX First", "the database answers first"
    assert WF["connections"]["Answered?"]["main"][0][0]["node"] == "Straight Answer"


def tag_alert(body: dict) -> list:
    js = "const $json = " + json.dumps({"body": body}) + ";\nconsole.log(JSON.stringify((() => {" + NODES["Tag Alert"]["parameters"]["jsCode"] + "})()))"
    return json.loads(subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout)


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_an_alert_opens_one_case_and_only_when_it_can():
    """Every alert once opened a case, n8n's own messages too: twenty at once, and nothing finished."""
    got = tag_alert({"kind": "attack_seen", "ref_type": "finding", "ref_id": "2", "subject": "<b>Attack"})
    assert got[0]["json"]["finding_id"] == "2" and "<" not in got[0]["json"]["note"]
    for none in ({"kind": "self_check", "ref_type": "asset", "ref_id": "web-01"}, {"kind": "automation", "ref_type": "finding", "ref_id": "2"}, {}):
        assert tag_alert(none) == [], none
    assert lead_case(source="alert", finding_id=2)["next"] == "case"
    assert lead_case(source="alert", finding_id=3)["next"] == "quiet", "it has a case already"
    assert lead_case(source="playbook", finding_id=3)["open_incident"] == 7, "somebody asked for this one"


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_a_report_never_disappears():
    """A report about a host VYREX does not know once ended at 'All Quiet', with nobody told."""
    assert lead_case(source="staff", host="WEB-01")["lead"]["id"] == 2                      # typed by a person
    assert lead_case(source="staff", host="db-01")["open_incident"] == 7
    for lost in ({"source": "staff", "host": "printer-7"}, {"source": "playbook", "finding_id": 99}, {"source": "alert", "finding_id": 99}):
        assert lead_case(**lost)["next"] == "report", lost
    assert lead_case(source="patrol", ranked=[])["next"] == "quiet"
    assert WF["connections"]["Case Found?"]["main"][1][0]["node"] == "Pass On Report"
    assert "<" not in lead_case(source="staff", host="web-01")["lead"]["title"]


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_the_watchtower_sees_a_stopped_detector():
    """It said "healthy" while the detector, the search store and an agent were all down (2026-12-27)."""
    def judge(**bodies):
        ok = {"Response Log Intact": {"ok": True, "length": 3}, "Evidence Log Intact": {"ok": True, "length": 3}, "Intel Fresh": {"feeds": []},
              "Forecast Drift": {"available": True, "status": "stable"}, "Agent Clocks": {"flagged": []}, "Decoys Untouched": [],
              "AI Pipeline": {"pending_outbox": 0}, "Silent And Stopped": {"looked_at": 9, "problems": []}} | bodies
        js = ("const A = " + json.dumps(ok) + "; const $ = n => ({ first: () => ({ json: A[n] === null ? { statusCode: 500 } : { statusCode: 200, body: A[n] } }) });\n"
              "console.log(JSON.stringify((() => {" + NODES["Judge Health"]["parameters"]["jsCode"] + "})()))")
        return json.loads(subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout)[0]["json"]
    assert judge()["healthy"]
    bad = judge(**{"Silent And Stopped": {"looked_at": 9, "problems": [{"title": "The detector has stopped", "detail": "last sign 30 minutes ago"}]}})
    assert not bad["healthy"] and bad["problems"][0]["check"] == "The detector has stopped"
    assert not judge(**{"Silent And Stopped": None})["healthy"], "no answer is not healthy"


def test_what_an_outsider_can_type_never_reaches_the_ai():
    """The staff form and alert subjects are free text. They are quoted to people, never put in a prompt."""
    for n in WF["nodes"]:
        if n["type"].endswith((".agent", ".chainLlm")) and n["name"] != "SOC Assistant":
            assert not re.search(r"\bnote\b", json.dumps(n["parameters"])), n["name"]
    assert "note" in NODES["Ask Duty Lead"]["parameters"]["message"] and "note" in NODES["Email SOC Team"]["parameters"]["html"]


def test_connections_hold_no_secret():
    for c in json.loads((N8N / "credentials/local-services.json").read_text(encoding="utf-8")):
        assert not any(c["data"].get(k) for k in ("user", "password", "apiKey"))
        assert (c["data"].get("host") or c["data"].get("baseUrl")) in {"mailpit", "http://ollama:11434"}
    used = {(k, v["id"]) for n in WF["nodes"] for k, v in n.get("credentials", {}).items()}
    assert used == {("smtp", "vyrexMailpitSmtp"), ("ollamaApi", "vyrexOllamaApi")}


FACTS = {"finding": {"id": 10776, "cve": "CVE-2026-123158", "risk": 82.4}, "host": {"name": "lab-vm-01"}, "peer": "203.0.113.45"}


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
@pytest.mark.parametrize("text,bad", [
    ("CVE-2026-123158 on lab-vm-01 has a risk of 82.4.", []),
    ("Finding 10776 talks to 203.0.113.45.", []),
    ("CVE-2026-999999 is the problem.", ["CVE-2026-999999"]),
    ("Also check db-server-02 now.", ["db-server-02"]),
    ("The risk is 97.", ["97"]),
    ("The risk is 2.4.", ["2.4"]),                       # part of 82.4 is not proof
    ("It connects to 203.0.113.4.", ["203.0.113.4"]),     # the start of a known address is not proof
    ("Fix CVE-2026-12315 first.", ["CVE-2026-12315"]),
])
def test_the_guard_finds_what_the_facts_do_not_say(text, bad):
    js = bcc.GUARD_JS + f"\nconsole.log(JSON.stringify(unproven({json.dumps(text)}, {json.dumps(json.dumps(FACTS))})))"
    assert json.loads(subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout) == bad


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
@pytest.mark.parametrize("text,fix,ok", [
    ("First update the openssh-server package to the latest version.", "none: no fixed version has been released", False),   # really written by the model
    ("Patch the host today.", None, False),                                                                                 # not known is not a yes
    ("No update is available yet, so isolate the host.", "none: no fixed version has been released", True),
    ("Isolate the host until a patch exists.", "none: no fixed version has been released", True),
    ("Update openssl first.", "apt-get install -y --only-upgrade libssl3", True),
    ("There is no released fix, so isolate the host.", "apt-get install -y --only-upgrade libssl3", False),                 # denies a fix that exists
    ("Without the update the host stays open.", "apt-get install -y --only-upgrade libssl3", True),
])
def test_advice_to_update_needs_a_released_fix(text, fix, ok):
    js = bcc.GUARD_JS + f"\nconsole.log(JSON.stringify(badAdvice({json.dumps(text)}, {json.dumps(fix)})))"
    assert (json.loads(subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout) == []) is ok


def fix(finding, plan=None):
    js = bcc.FIX_JS + f"\nconsole.log(JSON.stringify(releasedFix({json.dumps(finding)}, {json.dumps(plan)})))"
    return json.loads(subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout)


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_a_released_fix_an_unreleased_one_and_an_unknown_one_are_told_apart():
    """The evidence shapes are the ones in the live database. The canvas once read a field the API does
    not send, and told people that no fix existed for a CVE Ubuntu had fixed long before."""
    plan = {"commands": [{"command": "apt-get install -y --only-upgrade curl", "packages": ["curl"]},
                         {"command": "apt-get install -y --only-upgrade libssl3", "packages": ["libssl3"]}]}
    known = {"package_name": "libssl3", "evidence": {"distro": {"verdict": "vulnerable", "fixed_version": "3.0.2-0ubuntu1.21"}}}
    assert fix(known, plan) == "apt-get install -y --only-upgrade libssl3 (fixed in 3.0.2-0ubuntu1.21)"
    assert fix(known) == "version 3.0.2-0ubuntu1.21"
    assert fix({"package_name": "lodash", "evidence": {"fixed_version": "4.17.21"}}, plan) == "version 4.17.21"      # a scanner said so
    assert fix({"evidence": {"distro": {"verdict": "no_fix_yet", "release": "debian:bookworm"}}}, plan) == "none: debian:bookworm has not released a fix"
    for silent in ({"evidence": {"distro": {"verdict": "distro_silent"}}}, {"evidence": None}, {}, None):
        assert fix(silent, plan) is None, silent
