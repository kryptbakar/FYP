"""Download the public data the exploitation-model experiments need (needs internet).

    python fetch_training_data.py --dest /data [--staleness]

Writes, skipping anything already present:
  epss/epss_scores-YYYY-MM-DD.csv.gz   FIRST's daily EPSS files: every monthly snapshot from
                                       2021-07 to 2026-08, the quarterly test dates, and the
                                       days 30 and 90 before each (the model's trend features)
  exploitdb.csv                        Exploit-DB's master CSV (publication dates, type)
  poc.csv                              PoC-in-GitHub, non-fork repositories: cve,created,repo
  --staleness                          also the EPSS days the staleness replay (B2) needs:
                                       each 2024/2025 test date minus L in {1,7,14,30,60,90},
                                       and 30 and 90 days before each of those

These files are inputs to exploit_model_v3.py and staleness.py; they are not shipped.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import pathlib
import re
import tarfile
import time
import urllib.request
from datetime import date, timedelta

EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-{d}.csv.gz"
EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
POC_URL = "https://codeload.github.com/nomi-sec/PoC-in-GitHub/tar.gz/refs/heads/master"
LAGS = (1, 7, 14, 30, 60, 90)


def months(first=date(2021, 7, 1), last=date(2026, 8, 1)) -> list[date]:
    out, d = [], first
    while d <= last:
        out.append(d)
        d = date(d.year + (d.month == 12), d.month % 12 + 1, 1)
    return out


def test_dates() -> list[date]:
    return [date(y, m, 1) for y in (2023, 2024, 2025) for m in (1, 4, 7, 10)]


def epss_dates(staleness: bool) -> list[date]:
    base = set(months()) | set(test_dates())
    need = set()
    for t in base:
        need |= {t, t - timedelta(days=30), t - timedelta(days=90)}
    if staleness:
        for t in (d for d in test_dates() if d.year in (2024, 2025)):
            for lag in LAGS:
                s = t - timedelta(days=lag)
                need |= {s, s - timedelta(days=30), s - timedelta(days=90)}
    return sorted(d for d in need if d >= date(2021, 4, 14))      # EPSS starts 2021-04-14


def get(url: str, tries: int = 4) -> bytes:
    for k in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "vyrex-research-fetch"})
            with urllib.request.urlopen(req, timeout=180) as r:
                return r.read()
        except Exception as e:          # noqa: BLE001 - network: retry, then report
            if k == tries - 1:
                raise
            time.sleep(2 + 3 * k)
            last = e  # noqa: F841
    raise RuntimeError("unreachable")


def poc_rows(blob: bytes) -> list[tuple[str, str, str]]:
    """(cve, created, repo) for every NON-fork repository; parsed in memory, never extracted."""
    name_re = re.compile(r"(CVE-\d{4}-\d{4,})\.json$", re.I)
    rows = []
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        for m in tar:
            hit = name_re.search(m.name)
            if not (m.isfile() and hit) or m.size > 20_000_000:
                continue
            try:
                repos = json.loads(tar.extractfile(m).read())
            except (ValueError, AttributeError):
                continue
            for r in repos if isinstance(repos, list) else []:
                if isinstance(r, dict) and not r.get("fork") and isinstance(r.get("created_at"), str):
                    rows.append((hit.group(1).upper(), r["created_at"][:10], str(r.get("full_name") or "")))
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dest", type=pathlib.Path, required=True)
    ap.add_argument("--staleness", action="store_true")
    args = ap.parse_args()
    (args.dest / "epss").mkdir(parents=True, exist_ok=True)
    got = missing = 0
    for d in epss_dates(args.staleness):
        f = args.dest / "epss" / f"epss_scores-{d.isoformat()}.csv.gz"
        if f.exists() and f.stat().st_size > 1000:
            continue
        try:
            f.write_bytes(get(EPSS_URL.format(d=d.isoformat())))
            got += 1
        except Exception as e:          # noqa: BLE001
            missing += 1
            print(f"missing {d}: {e}", flush=True)
    print(f"epss: {got} downloaded, {missing} missing", flush=True)
    xdb = args.dest / "exploitdb.csv"
    if not xdb.exists():
        xdb.write_bytes(get(EXPLOITDB_URL))
        print("exploitdb.csv downloaded", flush=True)
    poc = args.dest / "poc.csv"
    if not poc.exists():
        rows = poc_rows(get(POC_URL))
        with poc.open("w", newline="") as fh:
            csv.writer(fh).writerows(rows)
        print(f"poc.csv: {len(rows)} non-fork repositories", flush=True)
    print("FETCH DONE", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
