"""Score an attack-simulation run (item 49): join the attacker's run log with what VYREX found.

For each test, the window runs from its start (t0) until the next test starts, capped at
t1 + WINDOW_S.
- detected: a Sigma finding on the victim whose earliest matching event falls in the window;
- technique match: one of those findings carries the test's ATT&CK technique, or its parent;
- time to detect: the finding's first_seen (when VYREX raised it) minus t0. That is the end
  to end time: agent -> edge -> NATS -> workers -> index -> detection pass;
- telemetry: what the agent shipped in the window, by kind, to tell "not collected" from
  "collected but no rule".
Baseline false positives are findings whose earliest event falls in the routine-admin phase.

Usage: python score.py runlog.json OUT_DIR   (PG_DSN and OS_URL from the environment)
"""
import json
import os
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path

import httpx
import psycopg
from psycopg.rows import dict_row

WINDOW_S = float(os.environ.get("WINDOW_S", "120"))
HOST = os.environ.get("SIM_HOST", "sim-victim")
INDEX = os.environ.get("SIM_INDEX", "attacksim-v1")


def ts(s: str | None) -> float | None:
    if not s:
        return None
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def findings(dsn: str) -> list[dict]:
    with psycopg.connect(dsn, row_factory=dict_row) as c:
        return c.execute(
            "SELECT rule_id, title, severity, attack, evidence, first_seen FROM findings "
            "WHERE source_tool='sigma' AND asset_id=%s", (HOST,)).fetchall()


def telemetry(os_url: str, a: float, b: float) -> dict:
    body = {"size": 0, "query": {"bool": {"filter": [
        {"term": {"host.host_id": HOST}},
        {"range": {"collected_at": {"gte": iso(a), "lt": iso(b)}}}]}},
        "aggs": {"k": {"terms": {"field": "kind", "size": 20}}}}
    r = httpx.post(f"{os_url}/{INDEX}/_search", json=body, timeout=30).json()
    return {x["key"]: x["doc_count"] for x in r.get("aggregations", {}).get("k", {}).get("buckets", [])}


def tech_match(test_t: str, attack: str | None) -> bool:
    if not attack:
        return False
    return attack == test_t or attack.split(".")[0] == test_t.split(".")[0]


def score(log: dict, fs: list[dict], os_url: str) -> dict:
    tests = log["tests"]
    for f in fs:
        f["_ev"] = ts((f["evidence"] or {}).get("first_event_at"))
        f["_seen"] = f["first_seen"].timestamp()
    rows = []
    for i, t in enumerate(tests):
        end = min(tests[i + 1]["t0"] if i + 1 < len(tests) else log["end"], t["t1"] + WINDOW_S)
        hit = [f for f in fs if f["_ev"] is not None and t["t0"] - 1 <= f["_ev"] < end]
        ttd = min((f["_seen"] - t["t0"] for f in hit), default=None)
        rows.append({
            "technique": t["technique"], "tactic": t["tactic"], "name": t["name"], "rc": t["rc"],
            "detected": bool(hit), "technique_match": any(tech_match(t["technique"], f["attack"]) for f in hit),
            "ttd_s": round(ttd, 1) if ttd is not None else None,
            "rules": sorted({f"{f['rule_id']} {f['title'].split(' [')[0].removeprefix('Sigma: ')} ({f['severity']})"
                             for f in hit}),
            "telemetry": telemetry(os_url, t["t0"] - 1, end),
        })
    b = log["baseline"]
    b_end = min(b["end"] + 30, tests[0]["t0"] if tests else log["end"])  # never into a test
    fp = [f for f in fs if f["_ev"] is not None and b["start"] - 1 <= f["_ev"] < b_end]
    det = [r for r in rows if r["detected"]]
    ttds = [r["ttd_s"] for r in det if r["ttd_s"] is not None]
    summary = {
        "techniques": len(rows), "detected": len(det),
        "coverage": round(len(det) / len(rows), 3) if rows else 0,
        "technique_matched": sum(r["technique_match"] for r in rows),
        "median_ttd_s": round(statistics.median(ttds), 1) if ttds else None,
        "max_ttd_s": max(ttds) if ttds else None,
        "baseline_commands": len(b["commands"]),
        "baseline_findings": len(fp),
        "baseline_findings_medium_plus": sum(f["severity"] not in ("LOW", "INFO") for f in fp),
        "baseline_rules": sorted({f"{f['rule_id']} {f['title'].split(' [')[0].removeprefix('Sigma: ')} ({f['severity']})"
                                  for f in fp}),
    }
    return {"summary": summary, "tests": rows}


def markdown(res: dict, log: dict, meta: dict) -> str:
    s = res["summary"]
    fit = meta.get("fit", {})
    lines = [
        f"# Attack simulation: {s['detected']}/{s['techniques']} techniques detected",
        "",
        f"- Detected: **{s['detected']}/{s['techniques']} ({s['coverage']:.0%})**; fit criterion >= {fit.get('detected_min', 0.7):.0%}.",
        f"- The finding carried the test's own ATT&CK technique (or its parent) for {s['technique_matched']} of them.",
        f"- Median time to detect: **{s['median_ttd_s']} s** (max {s['max_ttd_s']} s); fit <= {fit.get('median_ttd_max_s', 300)} s.",
        f"- Routine-admin baseline: {s['baseline_commands']} commands -> {s['baseline_findings']} findings "
        f"({s['baseline_findings_medium_plus']} at medium or above).",
        "",
        "| # | ATT&CK | Tactic | Atomic test | Detected | TTD (s) | Rules that fired | Telemetry in window |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for i, r in enumerate(res["tests"], 1):
        det = ("yes" + ("" if r["technique_match"] else " (other technique)")) if r["detected"] else "**no**"
        tel = ", ".join(f"{k} {v}" for k, v in sorted(r["telemetry"].items())) or "none"
        lines.append(f"| {i} | {r['technique']} | {r['tactic']} | {r['name']} | {det} | "
                     f"{r['ttd_s'] if r['ttd_s'] is not None else '-'} | {'<br>'.join(r['rules']) or '-'} | {tel} |")
    if s["baseline_rules"]:
        lines += ["", "Baseline findings (false positives on routine administration):", ""]
        lines += [f"- {x}" for x in s["baseline_rules"]]
    return "\n".join(lines) + "\n"


def main() -> None:
    log = json.loads(Path(sys.argv[1]).read_text())
    out = Path(sys.argv[2])
    fs = findings(os.environ["PG_DSN"])
    res = score(log, fs, os.environ.get("OS_URL", "http://opensearch:9200"))
    import yaml
    meta = yaml.safe_load((Path(__file__).parent / "plan.yaml").read_text())
    (out / "result.json").write_text(json.dumps(res, indent=1))
    (out / "result.md").write_text(markdown(res, log, meta))
    print(markdown(res, log, meta))


if __name__ == "__main__":
    main()
