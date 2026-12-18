"""FR-RSK-04 (c): put each sealed forecast's hashes outside the team's control.

    python ml/forecast_publish.py statement 2026-12-19            # write forecasts/<date>/STATEMENT.txt
    python ml/forecast_publish.py stamp 2026-12-19                # OpenTimestamps proof (needs the internet)
    python ml/forecast_publish.py tag 2026-12-19 --repo <public>  # signed tag forecast-<date> in a public repo
    python ml/forecast_publish.py audit --repo <public>           # the FR fit, over every ledger entry

Why. The ledger (forecasts/LEDGER.md) commits to each forecast's ranking and metadata by
SHA-256. A commit's date is set by whoever makes it, so it proves nothing about WHEN the
forecast existed. Two timestamps the team cannot set do:
  * an OpenTimestamps proof of the statement, anchored in a Bitcoin block (`ots stamp`, then
    `ots upgrade` a few hours later, verifiable by anyone with `ots verify`);
  * a signed tag in a public repository, pushed the same day (the host's push log is the
    other witness; the signature ties the tag to the team's key).

The statement is a small canonical text: the forecast date, its outcome window, the full
hashes of ranking.csv.gz and meta.json, and the model hash. `audit` checks, for every
forecast in the ledger:
  1. the statement matches the ledger line AND the files on disk (recomputed);
  2. the tag exists, its signature verifies (`git tag -v`), and its message is the statement;
  3. the timestamp proof verifies, and the block it names is dated no later than the forecast
     date (UTC). The outcome window opens the next day: the first KEV listing that can count
     is on forecast date + 1. `ots verify` prints the date to the day, so the test is
     "attested on or before the forecast date".
FR-RSK-04 (c) holds when every forecast since the first passes 2 and 3.

The stamp and the push need the internet: they run on the staging host, the same day as the
export (docs/FORECAST-PREREGISTRATION.md, "Procedure"). Nothing here sends anything anywhere
except `stamp`, which submits only the statement's SHA-256 digest to the OpenTimestamps
calendars.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
from datetime import date, timedelta

ROOT = pathlib.Path(__file__).resolve().parents[1]
FORECASTS = ROOT / "forecasts"
HORIZON_DAYS = 90
STATEMENT = "STATEMENT.txt"
_HEX = re.compile(r"`([0-9a-f]{16,64})…?`")
_OTS_OK = re.compile(r"attests (?:existence|data existed) as of (\d{4}-\d{2}-\d{2})")


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_ledger(text: str) -> list[dict]:
    """Forecast lines of LEDGER.md (a line recording a missed week has no hashes: skipped)."""
    out = []
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 6 or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", cells[0]):
            continue
        hashes = [_HEX.search(c) for c in cells[3:6]]
        if not all(hashes):
            continue
        out.append({"date": cells[0], "ranking_sha256": hashes[0].group(1), "meta_sha256": hashes[1].group(1),
                    "model_prefix": hashes[2].group(1), "population": cells[2].replace(",", "")})
    return out


def statement(folder: pathlib.Path) -> str:
    """The canonical statement for one forecast folder, from the files themselves."""
    meta = json.loads((folder / "meta.json").read_text())
    d = date.fromisoformat(meta["forecast_date"])
    return ("VYREX sealed-envelope forecast\n"
            f"forecast_date: {d}\n"
            f"outcome_window: KEV additions from {d + timedelta(days=1)} to {d + timedelta(days=HORIZON_DAYS)}\n"
            f"population: {meta.get('population')}\n"
            f"ranking.csv.gz sha256: {sha256_file(folder / 'ranking.csv.gz')}\n"
            f"meta.json sha256: {sha256_file(folder / 'meta.json')}\n"
            f"model sha256: {meta.get('model_sha256')}\n"
            "rules: docs/FORECAST-PREREGISTRATION.md\n")


def statement_fields(text: str) -> dict:
    return dict(line.split(": ", 1) for line in text.splitlines() if ": " in line)


def check_statement(entry: dict, folder: pathlib.Path) -> list[str]:
    """Problems with the stored statement (empty = consistent with the ledger and the files)."""
    p = folder / STATEMENT
    if not p.exists():
        return ["no STATEMENT.txt"]
    stored = p.read_text()
    probs = []
    if stored != statement(folder):
        probs.append("STATEMENT.txt does not match the forecast files")
    f = statement_fields(stored)
    # Scoring uses meta.json's forecast_date; it must be the ledger's (and the folder's) date,
    # or a back-dated meta would count KEV additions that were already known as hits.
    if f.get("forecast_date") != entry["date"] or folder.name != entry["date"]:
        probs.append(f"forecast_date {f.get('forecast_date')} is not the ledger date {entry['date']}")
    if f.get("ranking.csv.gz sha256") != entry["ranking_sha256"]:
        probs.append("ranking hash differs from the ledger")
    if f.get("meta.json sha256") != entry["meta_sha256"]:
        probs.append("meta hash differs from the ledger")
    if not str(f.get("model sha256", "")).startswith(entry["model_prefix"]):
        probs.append("model hash differs from the ledger")
    return probs


def _run(cmd: list[str], cwd=None, env=None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)


def ots_attested(proof: pathlib.Path) -> tuple[str | None, str]:
    """(UTC date the Bitcoin attestation names, or None; the client's output)."""
    r = _run(["ots", "verify", str(proof)], env={**os.environ, "TZ": "UTC"})
    out = (r.stdout + r.stderr).strip()
    m = _OTS_OK.search(out)
    return (m.group(1) if (m and r.returncode == 0) else None), out


def tag_name(d: str) -> str:
    return f"forecast-{d}"


def tag_message(repo: pathlib.Path, t: str) -> str:
    """The tag's message as written: the raw object minus its headers and signature block."""
    raw = _run(["git", "cat-file", "tag", t], cwd=repo).stdout
    body = raw.split("\n\n", 1)[1] if "\n\n" in raw else ""
    return body.split("-----BEGIN ", 1)[0]


def check_tag(repo: pathlib.Path, d: str, text: str) -> list[str]:
    t = tag_name(d)
    if _run(["git", "cat-file", "-t", t], cwd=repo).stdout.strip() != "tag":
        return [f"no annotated tag {t}"]
    probs = []
    if _run(["git", "tag", "-v", t], cwd=repo).returncode != 0:
        probs.append(f"tag {t}: signature does not verify")
    if tag_message(repo, t).strip() != text.strip():
        probs.append(f"tag {t}: message is not the statement")
    return probs


def audit(ledger: pathlib.Path, forecasts: pathlib.Path, repo: pathlib.Path | None) -> dict:
    rows = []
    for e in parse_ledger(ledger.read_text()):
        folder = forecasts / e["date"]
        r = {"date": e["date"], "statement": [], "tag": None, "timestamp": None}
        if not folder.exists():
            r["statement"] = ["forecast folder missing"]
            rows.append(r)
            continue
        r["statement"] = check_statement(e, folder)
        text = (folder / STATEMENT).read_text() if (folder / STATEMENT).exists() else ""
        r["tag"] = check_tag(repo, e["date"], text) if (repo and text) else ["not checked (no --repo)" if text else "no statement"]
        proof = folder / (STATEMENT + ".ots")
        if not proof.exists():
            r["timestamp"] = {"ok": False, "why": "no timestamp proof"}
        else:
            when, out = ots_attested(proof)
            r["timestamp"] = {"ok": bool(when) and when <= e["date"], "attested": when,
                              "why": None if when else f"not verified: {out[-200:]}"}
            if when and when > e["date"]:
                r["timestamp"]["why"] = f"attested {when}, after the window opened ({e['date']} + 1 day)"
        r["ok"] = not r["statement"] and r["tag"] == [] and r["timestamp"]["ok"]
        rows.append(r)
    return {"forecasts": rows, "fit_c": bool(rows) and all(r.get("ok") for r in rows),
            "passing": sum(bool(r.get("ok")) for r in rows), "total": len(rows)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["statement", "stamp", "tag", "audit"])
    ap.add_argument("date", nargs="?")
    ap.add_argument("--forecasts", type=pathlib.Path, default=FORECASTS)
    ap.add_argument("--repo", type=pathlib.Path, help="the public repository that holds the tags")
    a = ap.parse_args(argv)
    if a.cmd == "audit":
        res = audit(a.forecasts / "LEDGER.md", a.forecasts, a.repo)
        for r in res["forecasts"]:
            ts = r["timestamp"] or {}
            print(f"{r['date']}  {'PASS' if r.get('ok') else 'FAIL'}  statement: {'; '.join(r['statement']) or 'ok'}  "
                  f"tag: {'; '.join(r['tag'] or []) or 'ok'}  timestamp: "
                  f"{('attested ' + ts['attested']) if ts.get('ok') else ts.get('why')}")
        print(f"FR-RSK-04 (c): {res['passing']}/{res['total']} forecasts pass; fit {'met' if res['fit_c'] else 'NOT met'}")
        return 0 if res["fit_c"] else 1
    if not a.date:
        ap.error("this command needs the forecast date")
    folder = a.forecasts / a.date
    if a.cmd == "statement":
        p = folder / STATEMENT
        text = statement(folder)
        if p.exists() and p.read_text() != text:
            sys.exit(f"{p} exists and differs from the files: a statement is never rewritten")
        p.write_text(text)
        print(text, end="")
        return 0
    text = (folder / STATEMENT).read_text()
    if a.cmd == "stamp":
        r = _run(["ots", "stamp", str(folder / STATEMENT)])
        print((r.stdout + r.stderr).strip())
        return r.returncode
    if not a.repo:
        ap.error("tag needs --repo")
    if _run(["git", "rev-parse", "-q", "--verify", f"refs/tags/{tag_name(a.date)}"], cwd=a.repo).returncode == 0:
        sys.exit(f"tag {tag_name(a.date)} already exists: a forecast tag is never moved")
    r = _run(["git", "tag", "-s", tag_name(a.date), "-m", text], cwd=a.repo)
    print((r.stdout + r.stderr).strip() or f"signed tag {tag_name(a.date)} created; push it today: "
          f"git -C {a.repo} push origin {tag_name(a.date)}")
    return r.returncode


if __name__ == "__main__":
    raise SystemExit(main())
