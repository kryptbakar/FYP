"""Map a frozen corpus's cases to TODAY's findings, or refuse (plan item C1).

A corpus freezes `case_id = findings.id`. But the demo database is reseeded, and Postgres
then hands the same ids to DIFFERENT findings: in the 2026-08-29 corpus, case 1 is
"CVE-2023-0286 in openssl", while finding 1 in the database of 2026-11-29 is the xz backdoor
(CVE-2024-3094). Only 24 of its 63 ids existed at all. Joining labels to system verdicts
by raw id would have scored a human's openssl label against a verdict about xz, silently.

So every join goes through here:

* corpora exported from now on carry `case_key` = `findings.fingerprint` (a deterministic
  hash of asset, domain, rule, package and port: the same finding gets the same key in a
  reseeded database), and are joined on it;
* older corpora without it are joined on the id ONLY when today's finding with that id has
  the same title AND asset as the frozen case. Anything else is reported unresolved and
  left out, never guessed.

Pure functions plus one query, so the rules are unit-tested (eval/tests/test_case_keys.py).
"""
from __future__ import annotations

import csv
import pathlib
import re

HERE = pathlib.Path(__file__).resolve().parent
STAMP = re.compile(r"(\d{8}T\d{6}Z)")


def stamp_of(path: pathlib.Path) -> str:
    m = STAMP.search(path.name)
    if not m:
        raise ValueError(f"{path.name}: no corpus stamp (yyyymmddThhmmssZ) in the file name")
    return m.group(1)


def corpus_for(labels_path: pathlib.Path) -> pathlib.Path:
    """labels-<stamp>[-AB].csv, advisor-<stamp>-XY.csv, ai-draft-labels-<stamp>.csv -> cases-<stamp>.csv"""
    p = HERE / "cases" / f"cases-{stamp_of(labels_path)}.csv"
    if not p.exists():
        raise FileNotFoundError(f"{labels_path.name} belongs to corpus {p.name}, which is missing")
    return p


def same_corpus(*paths: pathlib.Path) -> None:
    """Two label files can only be compared case-by-case if they label the same corpus."""
    stamps = {stamp_of(p) for p in paths if p}
    if len(stamps) > 1:
        raise ValueError(f"label files from different corpora {sorted(stamps)}: their case ids "
                         "are not the same cases, so they cannot be compared")


def load_corpus(path: pathlib.Path) -> dict[str, dict]:
    with path.open(encoding="utf-8", newline="") as fh:
        return {r["case_id"].strip(): r for r in csv.DictReader(fh)}


def resolve(corpus: dict[str, dict], findings: list[dict]) -> tuple[dict[str, str], dict[str, str]]:
    """-> ({finding_id: case_id}, {case_id: why it could not be resolved})."""
    by_id = {str(f["id"]): f for f in findings}
    by_key = {f["fingerprint"]: f for f in findings if f.get("fingerprint")}
    mapping: dict[str, str] = {}
    unresolved: dict[str, str] = {}
    for cid, case in corpus.items():
        key = (case.get("case_key") or "").strip()
        if key:
            f = by_key.get(key)
            if not f:
                unresolved[cid] = "no finding with this case_key in the database"
                continue
        else:
            f = by_id.get(cid)
            if not f:
                unresolved[cid] = "id not in the database (reseeded?)"
                continue
            if (f.get("title") or "").strip() != (case.get("title") or "").strip() or \
               (f.get("asset_id") or "") != (case.get("asset_id") or ""):
                unresolved[cid] = (f"id now belongs to a different finding "
                                   f"({(f.get('title') or '')[:60]!r} on {f.get('asset_id')})")
                continue
        mapping[str(f["id"])] = cid
    return mapping, unresolved


def remap(verdicts: dict[str, dict], mapping: dict[str, str]) -> dict[str, dict]:
    """System verdicts keyed by finding id -> keyed by the corpus's case_id (resolved ones only)."""
    return {mapping[fid]: v for fid, v in verdicts.items() if fid in mapping}


def current_findings(conn) -> list[dict]:
    return conn.execute("SELECT id::text AS id, fingerprint, title, asset_id FROM findings").fetchall()


def report(unresolved: dict[str, str], total: int) -> None:
    if not unresolved:
        print(f"  all {total} corpus cases resolved to today's findings")
        return
    print(f"  !! {len(unresolved)} of {total} corpus cases do NOT resolve to today's findings and are")
    print("     left out of every label-vs-system number (never joined by a reused id):")
    for cid, why in sorted(unresolved.items(), key=lambda kv: int(kv[0]) if kv[0].isdigit() else 0)[:10]:
        print(f"       case {cid}: {why}")
    if len(unresolved) > 10:
        print(f"       ... and {len(unresolved) - 10} more")
