"""Weekly posture report: findings.csv + report.html, from the VYREX API (read-only).

Runs in the API image the chart already ships (Python standard library only), so the job
needs no extra image. It signs in as a viewer account (read-only role), reads the same
endpoints the console does, writes one dated directory under OUT, and signs out. Any HTTP
error fails the job, so a broken report is visible in Kubernetes rather than silently empty.

Environment:
  API              base URL, e.g. https://soc-vyrex-api.vyrex.svc:8000
  API_CA_FILE      CA bundle to verify the API's certificate (NFR-SEC-06); unset = system CAs
  REPORT_USER      viewer account; unset = no sign-in (development stack with auth off)
  REPORT_PASSWORD
  OUT              output directory (default /reports)
  TOP_N            findings in the report (default 50)
"""
from __future__ import annotations

import csv
import html
import json
import os
import ssl
import sys
import urllib.request
from collections import Counter
from datetime import datetime, timezone

API = os.environ.get("API", "http://localhost:8000").rstrip("/")
OUT = os.environ.get("OUT", "/reports")
TOP_N = int(os.environ.get("TOP_N", "50"))


def _ctx() -> ssl.SSLContext | None:
    if not API.startswith("https://"):
        return None
    ctx = ssl.create_default_context(cafile=os.environ.get("API_CA_FILE") or None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def call(method: str, path: str, token: str | None = None, body: dict | None = None):
    req = urllib.request.Request(API + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", "Accept": "application/json",
                                          **({"Authorization": f"Bearer {token}"} if token else {})})
    with urllib.request.urlopen(req, timeout=60, context=_ctx()) as r:
        raw = r.read()
    return json.loads(raw) if raw else None


def collect(token: str | None) -> dict:
    return {
        "ranking": call("GET", f"/risk/ranking?limit={TOP_N}", token) or [],
        "stats": call("GET", "/stats/summary", token) or {},
        "compliance": call("GET", "/compliance/summary", token) or {},
        "incidents": call("GET", "/incidents", token) or [],
    }


FIELDS = ["risk_rank", "id", "asset_id", "title", "severity", "cve_id", "source_tool", "risk_score",
          "kev", "cvss_score", "epss", "attack", "triage_status"]


def write_csv(path: str, ranking: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        for f in ranking:
            # A cell starting with = + - @ is a formula in a spreadsheet; neutralise it
            # (CSV injection: titles come from scanners and detections).
            w.writerow({k: ("'" + v if isinstance(v, str) and v[:1] in "=+-@" else v) for k, v in f.items()})


def render(d: dict, when: datetime) -> str:
    e = html.escape
    sev = Counter()
    for r in d["stats"].get("by_domain_severity", []):
        sev[(r.get("severity") or "UNKNOWN").upper()] += int(r.get("count") or 0)
    comp = {r["status"]: r["count"] for r in d["compliance"].get("by_status", [])}
    graded = sum(comp.get(k, 0) for k in ("pass", "fail", "partial")) or 1
    open_inc = [i for i in d["incidents"] if str(i.get("status", "")).lower() not in ("resolved", "closed", "remediated")]
    rows = "".join(
        f"<tr><td>{e(str(f.get('risk_rank', '')))}</td><td>{e(str(f.get('risk_score', '')))}</td>"
        f"<td>{e(str(f.get('severity', '')))}</td><td>{'KEV' if f.get('kev') else ''}</td>"
        f"<td>{e(str(f.get('asset_id', '')))}</td><td>{e(str(f.get('title', '')))}</td>"
        f"<td>{e(str(f.get('triage_status', '')))}</td></tr>" for f in d["ranking"])
    sev_rows = "".join(f"<tr><td>{e(k)}</td><td>{v}</td></tr>" for k, v in
                       sorted(sev.items(), key=lambda kv: ["CRITICAL", "HIGH", "MEDIUM", "LOW"].index(kv[0])
                              if kv[0] in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else 9))
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>VYREX weekly posture report {when:%Y-%m-%d}</title>
<style>body{{font-family:sans-serif;max-width:1100px;margin:2em auto;color:#111}}
table{{border-collapse:collapse;width:100%;margin:1em 0}}td,th{{border:1px solid #ccc;padding:4px 8px;text-align:left;font-size:13px}}
th{{background:#f3f3f3}}.k{{display:inline-block;margin-right:2em}}.k b{{font-size:1.6em;display:block}}</style></head><body>
<h1>VYREX weekly posture report</h1>
<p>Generated {when:%Y-%m-%d %H:%M UTC} from {e(API)}. Read-only; numbers as the API reported them.</p>
<div><span class="k"><b>{d['stats'].get('assets', '-')}</b>assets</span>
<span class="k"><b>{sum(sev.values())}</b>findings</span>
<span class="k"><b>{d['stats'].get('kev_findings', '-')}</b>known exploited (KEV)</span>
<span class="k"><b>{len(open_inc)}</b>open incidents</span>
<span class="k"><b>{round(100 * comp.get('pass', 0) / graded)}%</b>CIS controls passing</span></div>
<h2>Findings by severity</h2><table><tr><th>severity</th><th>findings</th></tr>{sev_rows}</table>
<h2>Top {len(d['ranking'])} by composite risk</h2>
<table><tr><th>rank</th><th>risk</th><th>severity</th><th></th><th>asset</th><th>finding</th><th>triage</th></tr>{rows}</table>
</body></html>"""


def main() -> int:
    user, pw = os.environ.get("REPORT_USER"), os.environ.get("REPORT_PASSWORD")
    token = None
    if user and pw:
        token = call("POST", "/auth/login", body={"username": user, "password": pw})["token"]
    try:
        data = collect(token)
    finally:
        if token:
            try:
                call("POST", "/auth/logout", token)
            except Exception as e:  # noqa: BLE001 - the session expires anyway
                print(f"logout failed: {e}", file=sys.stderr)
    when = datetime.now(timezone.utc)
    out = os.path.join(OUT, when.strftime("%Y-%m-%d"))
    os.makedirs(out, exist_ok=True)
    write_csv(os.path.join(out, "findings.csv"), data["ranking"])
    with open(os.path.join(out, "report.html"), "w", encoding="utf-8") as fh:
        fh.write(render(data, when))
    print(f"report written to {out}: {len(data['ranking'])} findings, {len(data['incidents'])} incidents")
    return 0


if __name__ == "__main__":
    sys.exit(main())
