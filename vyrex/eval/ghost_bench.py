"""Ghost-vulnerability benchmark analysis (innovation A1). Run by eval/bench/ghost/run_ghost_bench.sh.

    python eval/ghost_bench.py --dir <results dir> --forecast <forecasts/<date>/ranking.csv.gz>

<results dir> holds, for one lab host after an upgrade that restarted nothing:
    packages.tsv   dpkg-query on the upgraded host (what is on disk)
    runtime.json   `vyrex-agent dump-runtime` (what the running processes have mapped)
    trivy.json, grype.json   the scanners on the upgraded image

Questions answered, with the same matcher enrichment uses (Matcher.load on the live mirror):
  * what do Trivy, Grype and VYREX's package view report for the files on disk;
  * which CVEs do the RUNNING processes still have (domains.assess_runtime): ghosts;
  * how many ghosts does each scanner report (expected: none; they read the package list,
    which is correct for the disk and wrong for memory);
  * where the ghosts sit in the sealed forecast (KEV, or model percentile in forecast #1).
Writes summary.json and summary.md into the results dir.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import io
import json
import os
import pathlib
import sys

import psycopg

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "services" / "enrichment"))
sys.path.insert(0, str(HERE))
import domains  # noqa: E402
from bench_matcher import grype, packages, trivy  # noqa: E402
from matcher import Matcher  # noqa: E402

RELEASE = ("debian", "bookworm")


def forecast_pct(path: pathlib.Path | None) -> dict[str, float]:
    if not path or not path.exists():
        return {}
    with gzip.open(path, "rt") as fh:
        return {r["cve_id"]: float(r["model_pct"]) for r in csv.DictReader(io.StringIO(fh.read()))}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", type=pathlib.Path, required=True)
    ap.add_argument("--forecast", type=pathlib.Path)
    a = ap.parse_args()
    pk = packages(a.dir / "packages.tsv")
    runtime = json.loads((a.dir / "runtime.json").read_text())
    tf, tu = trivy(a.dir / "trivy.json")
    gf, gu = grype(a.dir / "grype.json")
    dsn = (f"host={os.getenv('POSTGRES_HOST', 'postgres')} dbname={os.getenv('POSTGRES_DB', 'soc_central')} "
           f"user={os.getenv('POSTGRES_USER', 'soc')} password={os.getenv('POSTGRES_PASSWORD', '')}")
    conn = psycopg.connect(dsn)          # stays open: the matcher loads products on demand
    m = Matcher.load(conn)
    on_disk = domains.assess_application("lab", pk, m, RELEASE, [])
    ghosts = domains.assess_runtime("lab", runtime, pk, m, RELEASE)
    domains.apply_runtime_tiers(on_disk, domains.runtime_index(runtime))
    pct = forecast_pct(a.forecast)

    scanners = {"trivy": tf | tu, "grype": gf | gu}
    ghost_rows = []
    for g in (x for x in ghosts if x.get("cve_id")):
        key = (g["cve_id"], g["package_name"])
        rt = g["evidence"]["runtime"]
        p = pct.get(g["cve_id"])
        ghost_rows.append({
            "cve_id": g["cve_id"], "package": g["package_name"], "in_memory": rt["in_memory"],
            "on_disk": rt["on_disk"], "processes": sorted({x["comm"] for x in rt["processes"]}),
            "listening": g["runtime_tier"] == "listening", "kev": bool(g.get("kev")),
            "forecast_pct": p, "forecast_top1pct": bool(p is not None and p >= 0.99),
            "severity": g["severity"], "cvss": g.get("cvss_score"),
            "reported_by_trivy": key in scanners["trivy"], "reported_by_grype": key in scanners["grype"],
        })
    ghost_rows.sort(key=lambda r: (not r["kev"], -(r["forecast_pct"] or 0), r["cve_id"]))
    unversioned = [g for g in ghosts if g["rule_id"] == "runtime/ghost-unversioned"]
    tiers = {t: sum(1 for f in on_disk if f.get("runtime_tier") == t) for t in ("installed", "loaded", "listening")}
    s = {
        "host": "Debian 12.0 release-day + nginx/openssh, fully upgraded, nothing restarted",
        "packages": len(pk),
        "runtime_packages_in_use": len([r for r in runtime if r.get("package")]),
        "processes_running_replaced_code": sorted({g["comm"] for r in runtime for g in (r.get("ghosts") or [])}),
        "on_disk": {"trivy": len(scanners["trivy"]), "grype": len(scanners["grype"]), "vyrex_package_view": len(on_disk)},
        "ghost_cves": len({r["cve_id"] for r in ghost_rows}),
        "ghost_findings": len(ghost_rows),
        "ghosts_in_listening_processes": sum(r["listening"] for r in ghost_rows),
        "ghosts_kev": sum(r["kev"] for r in ghost_rows),
        "ghosts_forecast_top1pct": sum(r["forecast_top1pct"] for r in ghost_rows),
        "ghosts_reported_by_trivy": sum(r["reported_by_trivy"] for r in ghost_rows),
        "ghosts_reported_by_grype": sum(r["reported_by_grype"] for r in ghost_rows),
        "unversioned_ghost_findings": len(unversioned),
        "on_disk_findings_by_runtime_tier": tiers,
        "ghosts": ghost_rows,
    }
    (a.dir / "summary.json").write_text(json.dumps(s, indent=1, default=str))
    lines = [f"# Ghost benchmark: {s['host']}", "",
             f"- Packages: {s['packages']}; in use by a running process: {s['runtime_packages_in_use']}",
             f"- Processes still running replaced code: {', '.join(s['processes_running_replaced_code']) or 'none'}",
             f"- On disk (what scanners see): Trivy {s['on_disk']['trivy']}, Grype {s['on_disk']['grype']}, "
             f"VYREX package view {s['on_disk']['vyrex_package_view']} CVE findings",
             f"- **Ghost CVEs still running: {s['ghost_cves']}** ({s['ghost_findings']} package/CVE pairs; "
             f"{s['ghosts_in_listening_processes']} in a listening process; {s['ghosts_kev']} in KEV; "
             f"{s['ghosts_forecast_top1pct']} in forecast #1's top 1%)",
             f"- Of those, reported by Trivy: {s['ghosts_reported_by_trivy']}; by Grype: {s['ghosts_reported_by_grype']}",
             "", "| CVE | Package | In memory | On disk | Processes | KEV | Forecast pct |", "|---|---|---|---|---|---|---|"]
    for r in ghost_rows[:40]:
        lines.append(f"| {r['cve_id']} | {r['package']} | {r['in_memory']} | {r['on_disk']} | "
                     f"{', '.join(r['processes'])} | {'yes' if r['kev'] else ''} | "
                     f"{'' if r['forecast_pct'] is None else round(r['forecast_pct'], 4)} |")
    (a.dir / "summary.md").write_text("\n".join(lines) + "\n")
    conn.close()
    print("\n".join(lines[:8]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
