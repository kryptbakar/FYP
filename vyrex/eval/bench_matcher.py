"""Benchmark VYREX's package -> CVE matching against Trivy and Grype on the same images.

    python eval/bench_matcher.py --dir <bench dir> --out <report.json>

<bench dir> holds, per image <name>:
    <name>.tsv          dpkg-query -W -f='${Package}\\t${Version}\\t${source:Package}\\t${source:Version}\\n'
    <name>.trivy.json   trivy image --scanners vuln --pkg-types os --format json <image>
    <name>.grype.json   grype <image> -o json
and images.json: {"<name>": {"image": "...", "distro": "debian", "release": "bookworm"}}.

VYREX is run exactly as enrichment runs it (Matcher.load against the live mirror, the same
match_package + suppression + unfixed policy), on the same package lists the scanners read.
The unit of comparison is (CVE, binary package). Two classes, compared separately, because the
tools treat them differently:
    fixable: a distro fix exists and is not installed (Trivy Status=fixed, Grype fix.state=fixed,
             VYREX verdict=vulnerable);
    unfixed: no fix released (Trivy affected/will_not_fix/fix_deferred, Grype not-fixed/wont-fix,
             VYREX no_fix_yet).
Neither scanner is ground truth. Where Trivy and Grype AGREE, that is the strongest available
reference, so recall is measured against their intersection and precision against their union,
and every VYREX disagreement is sampled with the reason VYREX gives, for a human to read.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
from collections import Counter

import psycopg

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "services" / "enrichment"))
import domains  # noqa: E402
from matcher import Matcher  # noqa: E402

TRIVY_FIXABLE = {"fixed"}
TRIVY_UNFIXED = {"affected", "will_not_fix", "fix_deferred", "end_of_life", "under_investigation"}
GRYPE_FIXABLE = {"fixed"}
GRYPE_UNFIXED = {"not-fixed", "wont-fix", "unknown"}


def packages(tsv: pathlib.Path) -> list[dict]:
    out = []
    for line in tsv.read_text().splitlines():
        c = line.split("\t")
        if len(c) < 2 or not c[0] or c[0].startswith("#"):
            continue
        name, v = c[0], c[1]
        src, sv = (c[2] if len(c) > 2 else ""), (c[3] if len(c) > 3 else "")
        out.append({"name": name, "version": v, "source": src if (not sv or sv == v) else f"{src} ({sv})"})
    return out


def trivy(path: pathlib.Path) -> tuple[set, set]:
    fix, unf = set(), set()
    for res in json.loads(path.read_text()).get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            if not v.get("VulnerabilityID", "").startswith("CVE-"):
                continue
            key = (v["VulnerabilityID"], v["PkgName"])
            st = (v.get("Status") or ("fixed" if v.get("FixedVersion") else "affected")).lower()
            (fix if st in TRIVY_FIXABLE else unf if st in TRIVY_UNFIXED else unf).add(key)
    return fix, unf - fix


def grype(path: pathlib.Path) -> tuple[set, set]:
    fix, unf = set(), set()
    for m in json.loads(path.read_text()).get("matches") or []:
        ids = [m["vulnerability"]["id"]] + [r.get("id") for r in m.get("relatedVulnerabilities") or []]
        cve = next((i for i in ids if i and i.startswith("CVE-")), None)
        if not cve:
            continue
        key = (cve, m["artifact"]["name"])
        st = ((m["vulnerability"].get("fix") or {}).get("state") or "unknown").lower()
        (fix if st in GRYPE_FIXABLE else unf).add(key)
    return fix, unf - fix


def vyrex(m: Matcher, pk: list[dict], release: tuple[str, str] | None):
    fix, unf_sig, unf_all, upstream_only, why = set(), set(), set(), set(), {}
    for p in pk:
        for x in m.match_package(p["name"], p["version"], p["source"], release):
            if x.suppressed:
                continue
            key, v = (x.cve_id, p["name"]), x.distro.get("verdict")
            why[key] = x.distro.get("why") or x.matched_range
            if v == "vulnerable":
                fix.add(key)
            elif v == "no_fix_yet":
                unf_all.add(key)
                if domains.report_unfixed(x, "significant"):
                    unf_sig.add(key)
            else:
                upstream_only.add(key)       # NVD range match with no distro verdict
    return fix, unf_sig, unf_all, upstream_only, why


def cmp(v: set, t: set, g: set) -> dict:
    both, either = t & g, t | g
    return {"vyrex": len(v), "trivy": len(t), "grype": len(g), "trivy_and_grype": len(both),
            "vyrex_and_trivy": len(v & t), "vyrex_and_grype": len(v & g), "all_three": len(v & both),
            "recall_vs_scanner_consensus": round(len(v & both) / len(both), 3) if both else None,
            "precision_vs_scanner_union": round(len(v & either) / len(v), 3) if v else None}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", type=pathlib.Path, required=True)
    ap.add_argument("--out", type=pathlib.Path, required=True)
    args = ap.parse_args()
    images = json.loads((args.dir / "images.json").read_text())
    dsn = (f"host={os.getenv('POSTGRES_HOST', 'postgres')} dbname={os.getenv('POSTGRES_DB', 'soc_central')} "
           f"user={os.getenv('POSTGRES_USER', 'soc')} password={os.getenv('POSTGRES_PASSWORD', '')}")
    report = {"images": {}}
    with psycopg.connect(dsn, autocommit=True) as conn:
        m = Matcher.load(conn)
        report["mirror"] = {
            "nvd_cves": conn.execute("SELECT count(*) FROM nvd_cve").fetchone()[0],
            "nvd_ranges": conn.execute("SELECT count(*) FROM nvd_affected").fetchone()[0],
            "distro_releases": sorted(f"{d}:{r}" for d, r in m.distro_coverage)}
        for name, meta in images.items():
            pk = packages(args.dir / f"{name}.tsv")
            rel = (meta["distro"], meta["release"])
            tf, tu = trivy(args.dir / f"{name}.trivy.json")
            gf, gu = grype(args.dir / f"{name}.grype.json")
            vf, vus, vua, vup, why = vyrex(m, pk, rel)
            nvd_only = {(x.cve_id, p["name"]) for p in pk for x in m.match_package(p["name"], p["version"], None, None)}
            only_v = sorted(vf - (tf | gf))
            missed = sorted((tf & gf) - vf)
            report["images"][name] = {
                "image": meta["image"], "packages": len(pk), "release": f"{rel[0]}:{rel[1]}",
                "fixable": cmp(vf, tf, gf),
                "unfixed": {"vyrex_significant": len(vus), "vyrex_all": len(vua), "trivy": len(tu), "grype": len(gu),
                            "vyrex_all_and_trivy": len(vua & tu), "vyrex_all_and_grype": len(vua & gu)},
                "vyrex_upstream_only_matches": len(vup),
                "nvd_only_matcher_before_distro_first": len(nvd_only),
                "vyrex_only_fixable_sample": [{"cve": c, "pkg": p, "why": why.get((c, p))} for c, p in only_v[:15]],
                "missed_fixable_sample": [{"cve": c, "pkg": p} for c, p in missed[:25]],
                "missed_fixable_total": len(missed), "vyrex_only_fixable_total": len(only_v),
                "missed_by_package": Counter(p for _, p in missed).most_common(10),
            }
            r = report["images"][name]["fixable"]
            print(f"{name:34s} fixable  V={r['vyrex']:4d} T={r['trivy']:4d} G={r['grype']:4d} T&G={r['trivy_and_grype']:4d} "
                  f"recall(T&G)={r['recall_vs_scanner_consensus']} precision(TuG)={r['precision_vs_scanner_union']}")
    args.out.write_text(json.dumps(report, indent=1, default=str))
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
