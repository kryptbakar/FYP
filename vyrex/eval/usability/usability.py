"""NFR-VAL-04 usability study: session preparation, server-side task checks, and scoring.

    python eval/usability/usability.py prepare P1 --api http://localhost:8000 > session-P1.json
    python eval/usability/usability.py check session-P1.json --api http://localhost:8000
    python eval/usability/usability.py score results.csv sus.csv --out eval/results/usability-<date>

The method is fixed in PROTOCOL.md (section 6 is what `score` computes). Standard library
only, so a facilitator can run it with any Python 3.10+. Credentials for the API come from
VYREX_USER / VYREX_PASSWORD (a read-only role is enough; default viewer/vyrex for a dev
install), never from the command line.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

TASKS = ("triage", "investigate", "request", "approve", "verify")
SUS_ITEMS = 10
FIT_SUCCESS = 0.80
FIT_SUS = 68.0
# two-sided 95% t critical values, df 1..30 (beyond: normal)
_T95 = [12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179, 2.160,
        2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086, 2.080, 2.074, 2.069, 2.064, 2.060, 2.056,
        2.052, 2.048, 2.045, 2.042]


# ------------------------------------------------------------------ scoring ---
def sus_score(responses: list[int]) -> float:
    """Brooke (1996): odd items contribute r-1, even items 5-r; the sum times 2.5 (0..100)."""
    if len(responses) != SUS_ITEMS or any(r not in (1, 2, 3, 4, 5) for r in responses):
        raise ValueError(f"SUS needs ten answers from 1 to 5, got {responses}")
    return 2.5 * sum((r - 1) if i % 2 == 0 else (5 - r) for i, r in enumerate(responses))


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def t_interval(xs: list[float]) -> tuple[float, float]:
    n = len(xs)
    if n < 2:
        return (float("nan"), float("nan"))
    m = sum(xs) / n
    sd = math.sqrt(sum((x - m) ** 2 for x in xs) / (n - 1))
    t = _T95[n - 2] if n - 1 <= len(_T95) else 1.959964
    return (m - t * sd / math.sqrt(n), m + t * sd / math.sqrt(n))


def read_results(path: Path) -> list[dict]:
    """The observer's sheet. A success with any assist, or over the limit, counts as a failure
    (PROTOCOL section 4); such rows are returned with `downgraded` so the report shows them."""
    rows = []
    with path.open(newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if not (r.get("participant") or "").strip():
                continue
            task = r["task"].strip().lower()
            if task not in TASKS:
                raise ValueError(f"unknown task {task!r} (expected one of {TASKS})")
            ok = r["success"].strip()
            if ok not in ("0", "1"):
                raise ValueError(f"success must be 0 or 1, got {ok!r} for {r['participant']}/{task}")
            assists = int((r.get("assists") or "0").strip() or 0)
            over = (r.get("over_limit") or "0").strip() == "1"
            success = ok == "1" and assists == 0 and not over
            rows.append({"participant": r["participant"].strip(), "task": task, "success": success,
                         "downgraded": ok == "1" and not success,
                         "time_s": float(r["time_s"]) if (r.get("time_s") or "").strip() else None,
                         "assists": assists, "errors": int((r.get("errors") or "0").strip() or 0)})
    seen = {(r["participant"], r["task"]) for r in rows}
    if len(seen) != len(rows):
        raise ValueError("a participant has the same task twice")
    for p in {r["participant"] for r in rows}:
        missing = [t for t in TASKS if (p, t) not in seen]
        if missing:
            raise ValueError(f"{p} is missing tasks {missing}: record a failure (0), never leave a row out")
    return rows


def read_sus(path: Path) -> dict[str, float]:
    out = {}
    with path.open(newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            p = (r.get("participant") or "").strip()
            if not p:
                continue
            if p in out:
                raise ValueError(f"{p} has two SUS rows")
            out[p] = sus_score([int(r[f"q{i}"]) for i in range(1, SUS_ITEMS + 1)])
    return out


def score(rows: list[dict], sus: dict[str, float]) -> dict:
    parts = sorted({r["participant"] for r in rows})
    if set(sus) != set(parts):
        raise ValueError(f"task sheet participants {parts} and SUS participants {sorted(sus)} differ")
    k, n = sum(r["success"] for r in rows), len(rows)
    per_task = {t: {"successes": sum(r["success"] for r in rows if r["task"] == t),
                    "attempts": sum(1 for r in rows if r["task"] == t),
                    "median_time_s": _median([r["time_s"] for r in rows if r["task"] == t and r["time_s"] is not None])}
                for t in TASKS}
    sus_vals = [sus[p] for p in parts]
    mean_sus = sum(sus_vals) / len(sus_vals)
    rate = k / n
    return {"participants": parts, "n": len(parts),
            "task_success": {"successes": k, "attempts": n, "rate": rate, "wilson95": wilson(k, n)},
            "per_task": per_task,
            "downgraded": [f"{r['participant']}/{r['task']}" for r in rows if r["downgraded"]],
            "sus": {"per_participant": {p: sus[p] for p in parts}, "mean": mean_sus, "t95": t_interval(sus_vals)},
            "fit": {"task_success_ge_0.80": rate >= FIT_SUCCESS, "mean_sus_ge_68": mean_sus >= FIT_SUS,
                    "met": rate >= FIT_SUCCESS and mean_sus >= FIT_SUS,
                    "five_participants": len(parts) >= 5}}


def _median(xs):
    xs = sorted(xs)
    if not xs:
        return None
    m = len(xs) // 2
    return xs[m] if len(xs) % 2 else (xs[m - 1] + xs[m]) / 2


def report_md(s: dict) -> str:
    ts, su = s["task_success"], s["sus"]
    lo, hi = ts["wilson95"]
    slo, shi = su["t95"]
    lines = ["# NFR-VAL-04 usability study: results", "",
             f"- Participants: {s['n']} ({', '.join(s['participants'])})"
             + ("" if s["fit"]["five_participants"] else " — FEWER THAN FIVE: the fit cannot be claimed"),
             f"- Task success: **{ts['successes']}/{ts['attempts']} = {ts['rate']:.0%}** (95% Wilson {lo:.2f}-{hi:.2f}); fit >= 80%: "
             + ("met" if s["fit"]["task_success_ge_0.80"] else "**not met**"),
             f"- Mean SUS: **{su['mean']:.1f}** (95% t {slo:.1f}-{shi:.1f}); fit >= 68: "
             + ("met" if s["fit"]["mean_sus_ge_68"] else "**not met**"),
             f"- NFR-VAL-04: **{'met' if s['fit']['met'] and s['fit']['five_participants'] else 'not met'}** "
             "(both point estimates; intervals reported, not used to pass or fail)", "",
             "| Task | Successes | Median time (s) |", "|---|---|---|"]
    for t, v in s["per_task"].items():
        mt = v["median_time_s"]
        lines.append(f"| {t} | {v['successes']}/{v['attempts']} | {'-' if mt is None else f'{mt:.0f}'} |")
    lines += ["", "| Participant | SUS |", "|---|---|"]
    lines += [f"| {p} | {v:.1f} |" for p, v in su["per_participant"].items()]
    if s["downgraded"]:
        lines += ["", "Marked successful by the observer but counted as failures (assisted or over the time "
                  "limit, PROTOCOL section 4): " + ", ".join(s["downgraded"])]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------- the server ---
class Api:
    def __init__(self, base: str):
        self.base, self.token = base.rstrip("/"), None
        user, pw = os.environ.get("VYREX_USER", "viewer"), os.environ.get("VYREX_PASSWORD", "vyrex")
        try:
            self.token = self._req("POST", "/auth/login", {"username": user, "password": pw}).get("token")
        except Exception:      # auth off (dev): reads work without a token
            self.token = None

    def _req(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json",
                                              **({"Authorization": f"Bearer {self.token}"} if self.token else {})})
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read() or b"null")

    def get(self, path):
        return self._req("GET", path)


def _after(ts: str | None, start: str) -> bool:
    if not ts:
        return False
    return datetime.fromisoformat(ts.replace("Z", "+00:00")) >= datetime.fromisoformat(start)


def pick_target(ranking: list[dict]) -> dict | None:
    """The riskiest OPEN, KEV-listed finding (task 1's wording depends on KEV)."""
    for f in sorted(ranking, key=lambda r: (r.get("risk_rank") or 1e9, r.get("id") or 0)):
        if f.get("kev") and (f.get("triage_status") or "open") == "open" and f.get("asset_id"):
            return f
    return None


def tied(ranking: list[dict], f: dict) -> list[int]:
    return sorted(r["id"] for r in ranking if r.get("asset_id") == f["asset_id"] and r.get("kev")
                  and (r.get("triage_status") or "open") == "open" and r.get("risk_rank") == f.get("risk_rank"))


def prepare(api: Api, participant: str) -> dict:
    ranking = api.get("/risk/ranking?limit=500")
    f = pick_target(ranking)
    if not f:
        raise SystemExit("no open KEV-listed finding on a host: reseed the demo (make demo) first")
    invs = [i for i in api.get(f"/findings/{f['id']}/investigations") if i.get("status") in ("completed", "partial")]
    return {"participant": participant, "started_at": datetime.now(timezone.utc).isoformat(),
            "target": {"finding": f["id"], "host": f["asset_id"], "cve": f.get("cve_id"), "title": f.get("title"),
                       # findings tied with it (same rank on the same host, e.g. one CVE in three
                       # packages): triaging any of them answers task 1 correctly
                       "accept": tied(ranking, f)},
            "investigation": invs[0]["investigation_id"] if invs else None,
            "note": None if invs else "no completed investigation for the target: start one (POST /investigations) "
                                       "and re-run prepare before the participant arrives"}


def check(api: Api, s: dict, analyst="analyst", approver="approver") -> dict:
    start, fid, host = s["started_at"], s["target"]["finding"], s["target"]["host"]
    out = {}
    seen = {i: api.get(f"/findings/{i}") for i in (s["target"].get("accept") or [fid])}
    done = [i for i, f in seen.items() if (f.get("triage_status") or "open") != "open"
            and f.get("triaged_by") == analyst and _after(f.get("triaged_at"), start)]
    out["triage"] = {"ok": bool(done), "triaged": done,
                     "seen": {i: {k: f.get(k) for k in ("triage_status", "triaged_by", "triaged_at")} for i, f in seen.items()}}
    rep = api.get(f"/investigations/{s['investigation']}/report") if s.get("investigation") else {}
    out["investigate"] = {"ok": bool(rep) and rep.get("reviewed_by") == analyst and _after(rep.get("reviewed_at"), start),
                          "seen": {k: (rep or {}).get(k) for k in ("analyst_action", "reviewed_by", "reviewed_at")}}
    acts = [a for a in api.get("/actions") if a.get("agent_id") == host and a.get("action_type") == "network_isolate"
            and _after(a.get("created_at"), start)]
    mine = [a for a in acts if a.get("requested_by") == analyst]
    out["request"] = {"ok": bool(mine), "seen": [{k: a.get(k) for k in ("id", "status", "requested_by", "created_at")} for a in acts]}
    names = lambda a: [(x or {}).get("approver") for x in a.get("approvals") or []]
    approved = [a for a in mine if approver in names(a)]
    out["approve"] = {"ok": bool(approved), "seen": [{"id": a["id"], "approvals": names(a), "status": a.get("status")} for a in mine]}
    trail = api.get(f"/response/actions/{mine[0]['id']}/audit") if mine else []
    ver = api.get("/response/audit/verify")
    out["verify"] = {"ok": None, "observer_confirms": True,
                     "server_shows": {"events": [(e.get("event"), e.get("actor")) for e in trail], "chain_ok": ver.get("ok")}}
    return out


# --------------------------------------------------------------------- main ---
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare"); p.add_argument("participant"); p.add_argument("--api", default="http://localhost:8000")
    c = sub.add_parser("check"); c.add_argument("session", type=Path); c.add_argument("--api", default="http://localhost:8000")
    s = sub.add_parser("score"); s.add_argument("results", type=Path); s.add_argument("sus", type=Path); s.add_argument("--out", type=Path)
    a = ap.parse_args(argv)
    if a.cmd == "prepare":
        print(json.dumps(prepare(Api(a.api), a.participant), indent=1))
    elif a.cmd == "check":
        print(json.dumps(check(Api(a.api), json.loads(a.session.read_text())), indent=1, default=str))
    else:
        res = score(read_results(a.results), read_sus(a.sus))
        md = report_md(res)
        if a.out:
            a.out.mkdir(parents=True, exist_ok=True)
            (a.out / "score.json").write_text(json.dumps(res, indent=1))
            (a.out / "score.md").write_text(md)
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
