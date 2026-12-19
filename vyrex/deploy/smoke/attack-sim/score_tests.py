#!/usr/bin/env python3
"""Score measurement 2 (v2/PREREGISTRATION.md) from what VYREX stored, not from what it might match.

    python3 score_tests.py OUT_DIR HOST=runlog.json[:label] ...

OUT_DIR holds `trace.jsonl` (one line per matched event, written by the detector after the finding
was stored) and `findings.json` (the findings table after the run). A window counts as detected
when a finding that exists in the table stands for an event inside the window, on that host. Time
to detect is the first such finding stored minus the start of the test. Runs with the same label
are scored together.
"""
import collections
import gzip
import json
import math
import statistics
import sys
from datetime import datetime
from pathlib import Path

LEVEL = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
HERE = Path(__file__).resolve().parent
SEEN = {"4ff61684-ad91-405c-9fbc-048354ff1d07"}
EARLY_S = 0.3   # clock difference between the runner and the victim that is still tolerated


def ts(text: str) -> float:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def family(t: dict) -> str:
    return (t["technique"] or "").split(".")[0]


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 0.0
    p, d = k / n, 1 + z * z / n
    mid, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (mid - half) / d), min(1.0, (mid + half) / d)


def rate(k: int, n: int) -> str:
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {100 * k / max(1, n):.1f}% (95% CI {100 * lo:.1f} to {100 * hi:.1f})"


def score_windows(log: dict, host: str, trace: list[dict], stored: set[str]) -> list[dict]:
    rows = sorted(((ts(r["event_at"]), ts(r["stored_at"]), r) for r in trace if r["host"] == host and r["fingerprint"] in stored),
                  key=lambda x: x[:2])
    out = []
    for w in log["windows"]:
        hits = [(seen, r) for at, seen, r in rows if w["start"] - EARLY_S <= at <= w["end"]]
        level = max((LEVEL[r["severity"]] for _, r in hits), default=0)
        first = min((seen for seen, r in hits if LEVEL[r["severity"]] >= 1), default=None)
        out.append({"kind": w["kind"], "technique": w.get("technique"), "id": w.get("id"), "name": w.get("name"),
                    "valid": w.get("valid", True), "rc": w["rc"], "level": level,
                    "ttd_s": round(first - w["start"], 1) if first else None,
                    "rules": sorted({f"{r['rule']} ({r['severity']})" for _, r in hits if LEVEL[r["severity"]] >= 1})})
    return out


def summary(rows: list[dict]) -> dict:
    out = {}
    for kind in ("attack", "benign", "empty"):
        every = [r for r in rows if r["kind"] == kind]
        ok = [r for r in every if r["valid"]]
        if every:
            out[kind] = {"attempted": len(every), "valid": len(ok),
                         "any": sum(r["level"] >= 1 for r in ok), "medium": sum(r["level"] >= 2 for r in ok),
                         "any_of_attempted": sum(r["level"] >= 1 for r in every)}
    ok = [r for r in rows if r["kind"] == "attack" and r["valid"]]
    if ok:
        best = collections.defaultdict(int)
        for r in ok:
            best[r["technique"]] = max(best[r["technique"]], r["level"])
        out["techniques"] = {"valid": len(best), "any": sum(v >= 1 for v in best.values()), "medium": sum(v >= 2 for v in best.values())}
        t = [r["ttd_s"] for r in ok if r["ttd_s"] is not None]
        out["ttd_s"] = {"median": statistics.median(t), "max": max(t)} if t else None
    return out


def markdown(title: str, rows: list[dict], s: dict) -> str:
    out = [f"## {title}", ""]
    if "attack" in s:
        a, q = s["attack"], s["techniques"]
        out += [f"- Detected, any severity: **{rate(a['any'], a['valid'])}** of valid tests; {rate(a['any_of_attempted'], a['attempted'])} of attempted.",
                f"- Detected at MEDIUM or above: **{rate(a['medium'], a['valid'])}**.",
                f"- Techniques: {q['any']}/{q['valid']} at any severity, {q['medium']}/{q['valid']} at MEDIUM or above."]
        if s["ttd_s"]:
            out.append(f"- Time to detect: median {s['ttd_s']['median']:.1f} s, longest {s['ttd_s']['max']:.1f} s.")
    if "benign" in s:
        b = s["benign"]
        out += [f"- False alarms at MEDIUM or above: **{rate(b['medium'], b['valid'])}** of benign commands; any severity {rate(b['any'], b['valid'])}."]
    if "empty" in s:
        e = s["empty"]
        out.append(f"- Chance level (empty windows): any {rate(e['any'], e['valid'])}; MEDIUM or above {rate(e['medium'], e['valid'])}.")
    missed = [r for r in rows if r["kind"] == "attack" and r["valid"] and r["level"] == 0]
    if any(r["kind"] == "attack" for r in rows):
        out += ["", f"Missed ({len(missed)}):", ""] + [f"- {r['technique']} {r['name']}" for r in missed]
        bad = [r for r in rows if r["kind"] == "attack" and not r["valid"]]
        out += ["", f"Invalid, not scored ({len(bad)}):", ""] + [f"- {r['technique']} {r['name']} (exit {r['rc']})" for r in bad]
        out += ["", "| ATT&CK | Test | Level | Time (s) | Rules |", "|---|---|---|---|---|"]
        names = {v: k for k, v in LEVEL.items()}
        out += [f"| {r['technique']} | {r['name']} | {names[r['level']] if r['level'] else '**missed**'} | {r['ttd_s'] if r['ttd_s'] is not None else '-'} | "
                f"{', '.join(x.rsplit('/', 1)[-1].replace('.yml', '') for x in r['rules'][:5])} |"
                for r in rows if r["kind"] == "attack" and r["valid"]]
    return "\n".join(out) + "\n"


def main() -> None:
    out = Path(sys.argv[1])
    packed = out / "trace.jsonl.gz"   # how a finished run is kept
    text = gzip.decompress(packed.read_bytes()).decode() if packed.exists() else (out / "trace.jsonl").read_text()
    trace = [json.loads(line) for line in text.splitlines()]
    stored = {f["fingerprint"] for f in json.loads((out / "findings.json").read_text())}
    sets = collections.defaultdict(list)
    for arg in sys.argv[2:]:
        host, rest = arg.split("=", 1)
        path, _, label = rest.partition(":")
        sets[label or path] += score_windows(json.loads(Path(path).read_text()), host, trace, stored)
    dev = {family(t) for t in json.loads((HERE / "v2/attacks.json").read_text()) if t["split"] == "dev"}
    for label, rows in list(sets.items()):
        seen = [r for r in rows if r["id"] in SEEN]
        if seen:     # amendment A1: scored on its own line
            sets[label] = rows = [r for r in rows if r["id"] not in SEEN]
            sets[f"{label}, the test seen before the freeze (A1)"] = seen
        new = [r for r in rows if r["kind"] != "attack" or family(r) not in dev]
        if any(r["kind"] == "attack" for r in new) and len(new) < len(rows):
            sets[f"{label}, only technique families absent from dev"] = new
    doc, data = [], {}
    for label, rows in sets.items():
        s = summary(rows)
        data[label] = {"summary": s, "windows": rows}
        doc.append(markdown(label, rows, s))
        print(label, json.dumps(s))
    (out / "result.json").write_text(json.dumps(data, indent=1))
    (out / "result.md").write_text("# Detection measurement 2\n\n" + "\n".join(doc))


if __name__ == "__main__":
    main()
