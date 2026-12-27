"""The 27 automations say only what VYREX answered, cannot decide, and call nothing outside."""
from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1]
FLOWS = HERE / "workflows"
CATALOG = json.loads((FLOWS / "vyrex-complete-automation.json").read_text(encoding="utf-8"))
NODES = [n for n in CATALOG["nodes"] if not n["type"].endswith("stickyNote")]
BY = {n["name"]: n for n in NODES}


def test_the_file_is_what_the_script_builds():
    spec = importlib.util.spec_from_file_location("build_catalog", HERE / "build_catalog.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert m.build() == CATALOG, "run: python3 deploy/n8n/build_catalog.py"


def test_all_27_rows_start_and_every_node_is_reached():
    starts = [n["name"] for n in NODES if n["type"].endswith(("Trigger", "webhook"))]
    assert sorted(s[:2] for s in starts if s[0].isdigit()) == [f"{i:02d}" for i in range(1, 28)]
    seen, todo = set(), list(starts)
    while todo:
        n = todo.pop()
        seen.add(n)
        todo += [t["node"] for out in CATALOG["connections"].get(n, {}).get("main", []) for t in out]
    assert seen == set(BY)


def test_messages_are_made_from_answers_never_fixed():
    tells = [n for n in NODES if n["parameters"].get("url", "").endswith("/notifications")]
    assert len(tells) >= 24
    for n in tells:
        assert "$json" in n["parameters"]["jsonBody"], f"{n['name']} sends a fixed sentence"
    for n in NODES:
        assert "CHAT_WEBHOOK_URL" not in json.dumps(n["parameters"]), "a message to an address that is empty by default is lost"


def test_only_vyrex_is_called_and_nothing_is_approved():
    for n in NODES:
        url = n["parameters"].get("url")
        if url:
            assert url.startswith("={{ $env.VYREX_API }}/"), n["name"]
            assert not re.search(r"approve|reject|/defense|/users|/agents", url), n["name"]


def test_a_refusal_is_an_error_not_an_empty_list():
    for n in NODES:
        if n["name"].endswith("Decide"):
            assert "throw new Error(`VYREX answered" in n["parameters"]["jsCode"]


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_the_decisions_on_known_answers():
    """Runs the real code of the rows, with answers made up here."""
    now = "const iso = m => new Date(Date.now() + m * 60000).toISOString();"
    case = lambda rows: "[" + ",".join(rows) + "]"  # noqa: E731
    rows = {
        "10 · Decide": ({"10 · Cases": case(["{id:1,title:'soon',status:'open',sla_breached:false,sla_due:iso(60),assignee:null}",
                                             "{id:2,title:'later',status:'open',sla_breached:false,sla_due:iso(900),assignee:null}",
                                             "{id:3,title:'done',status:'closed',sla_breached:false,sla_due:iso(60)}"])}, 1, "Case #1 must be solved within"),
        "08 · Decide": ({"08 · Actions": case(["{id:7,action_type:'host_isolate',agent_id:'a',status:'pending_approval',approvals:[{}],created_at:iso(-20),requested_by:'x',params:{}}",
                                               "{id:8,action_type:'ip_block',agent_id:'a',status:'completed',created_at:iso(-20)}"])}, 1, "waits for a second person"),
        "07 · Decide": ({"07 · Open findings": case([f"{{source_tool:'sigma',triage_status:'open',rule_id:'r',title:'Reverse shell [x]',asset_id:'h{i}'}}" for i in range(3)])}, 1, "same attack sign on 3 machines"),
        "06 · Decide": ({"06 · Known-bad contacts": case([f"{{indicator:'203.0.113.9',asset_id:'h{i}',seen_at:iso(-5)}}" for i in range(2)])}, 1, "2 machines contacted"),
        "15 · Decide": ({"15 · Action log": "{ok:false,reason:'cut',length:4}", "15 · Evidence log": "{ok:true,length:9}"}, 1, "action log does not verify"),
        "20 · Decide": ({"20 · Drift": "{available:true,status:'stable',features:[]}"}, 0, ""),
        "12 · Decide": ({"12 · Alerts": case(["{severity:'critical',kind:'attack_seen',title:'t',created_at:iso(-40)}", "{severity:'critical',kind:'automation',title:'own',created_at:iso(-40)}"])}, 1, "1 alert for half an hour"),
    }
    for name, (answers, n, text) in rows.items():
        table = ",".join(f"{json.dumps(k)}: {v}" for k, v in answers.items())
        js = (f"{now} const A = {{{table}}}; const $ = k => ({{first: () => ({{json: {{statusCode: 200, body: A[k]}}}})}});"
              f"console.log(JSON.stringify((() => {{ {BY[name]['parameters']['jsCode']} }})()))")
        r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=20)
        assert r.returncode == 0, f"{name}: {r.stderr[-400:]}"
        out = json.loads(r.stdout)
        assert len(out) == n and (not n or text in out[0]["json"]["title"]), f"{name}: {out}"
        broken = js.replace("statusCode: 200", "statusCode: 403")
        assert "VYREX answered 403" in subprocess.run(["node", "-e", broken], capture_output=True, text=True, timeout=20).stderr, name
