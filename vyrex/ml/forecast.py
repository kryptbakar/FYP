"""The sealed-envelope forecast (innovation B1; docs/FORECAST-PREREGISTRATION.md).

    python forecast.py freeze                       # deterministic SHA-256 of the frozen model
    python forecast.py export  --out /forecasts     # this week's forecast + ledger line
    python forecast.py reveal  --out /forecasts     # score every forecast whose window closed
    (make forecast-weekly, make forecast-reveal)

Every week the frozen exploitation model (v3) ranks every CVE that is not yet in CISA KEV.
The ranking is written with that day's EPSS and CVSS embedded (the baselines), hashed, and
the hash appended to a ledger that is published BEFORE the outcome exists. Ninety days
later, `reveal` checks which CVEs CISA actually listed, using only the files whose hashes
were published. A backtest can always be suspected of tuning on the test years; a
forecast published before its outcome cannot.

The analysis is fixed in the pre-registration and implemented here; nothing in `reveal`
may change after forecast #1 except bug fixes recorded in the ledger.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import math
import pathlib
import sys
from datetime import date, datetime, timedelta, timezone

import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

HORIZON_DAYS = 90
MODEL_DIR = pathlib.Path(__file__).resolve().parent / "models" / "exploit-model-v3"
LEDGER = "LEDGER.md"
COLUMNS = ["rank", "cve_id", "model_score", "model_pct", "epss", "epss_percentile", "cvss"]
TOP_FRACS = {"top_1pct": 0.01, "top_0.1pct": 0.001}


# ------------------------------------------------------------ hashing ---
def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def model_hash(model_dir: pathlib.Path = MODEL_DIR) -> str:
    """One digest for the whole model directory: SHA-256 over the sorted
    "relative/path\\0sha256\\n" lines, so it does not depend on file order or timestamps."""
    lines = []
    for p in sorted(model_dir.rglob("*")):
        if p.is_file():
            lines.append(f"{p.relative_to(model_dir).as_posix()}\0{sha256_file(p)}\n")
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def write_gz_csv(path: pathlib.Path, header: list[str], rows) -> None:
    """Deterministic gzip (mtime 0, no file name): the same rows always hash the same."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(header)
    w.writerows(rows)
    with path.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        gz.write(buf.getvalue().encode())


def read_gz_csv(path: pathlib.Path) -> list[dict]:
    with gzip.open(path, "rt", newline="") as fh:
        return list(csv.DictReader(fh))


# ------------------------------------------------------------- export ---
def _fmt(x, nd):
    return "" if x is None or (isinstance(x, float) and math.isnan(x)) else f"{x:.{nd}g}"


def ranking_rows(ids, scores, pct, epss, epss_pct, cvss) -> list[list]:
    """Rank 1 = most likely to be exploited. Ties in the model score are broken by CVE id,
    so the order is reproducible."""
    order = sorted(range(len(ids)), key=lambda i: (-float(scores[i]), ids[i]))
    return [[r + 1, ids[i], _fmt(float(scores[i]), 6), _fmt(float(pct[i]), 6), _fmt(epss[i], 5),
             _fmt(epss_pct[i], 5), _fmt(cvss[i], 3)] for r, i in enumerate(order)]


def top_signals(S, rows, X, names, scores, k=25) -> list[dict]:
    """The top-k CVEs with the signals behind them (the weekly "why now" note)."""
    col = {n: names.index(n) for n in ("n_poc", "days_since_poc", "has_msf", "n_exploits",
                                        "epss", "epss_delta90", "vendor_kev_90d", "cvss")}
    order = np.argsort(-scores, kind="mergesort")[:k]
    out = []
    for j in order:
        x = X[j]

        def val(n):
            v = float(x[col[n]])
            return None if math.isnan(v) else v
        out.append({"cve_id": S["ids"][rows[j]], "github_pocs": val("n_poc"), "days_since_first_poc": val("days_since_poc"),
                    "metasploit": val("has_msf"), "exploitdb_entries": val("n_exploits"), "epss": val("epss"),
                    "epss_change_90d": val("epss_delta90"), "vendor_kev_last_90d": val("vendor_kev_90d"),
                    "cvss": None if val("cvss") is None else round(val("cvss"), 1)})
    return out


def feed_sync_times(conn) -> dict:
    """When each mirror feed last synced (feed_sync_log). Recorded since forecast #2, after
    forecast #1's PoC download failed and the previous day's PoC index was used."""
    try:
        return {f: ts.isoformat(timespec="seconds") for f, ts in
                conn.execute("SELECT feed, synced_at FROM feed_sync_log ORDER BY feed").fetchall()}
    except Exception:  # noqa: BLE001 - a mirror without the bookkeeping table
        return {}


def new_forecast_folder(out_dir: pathlib.Path, forecast_date: date) -> pathlib.Path:
    """The folder for one forecast. A forecast is never overwritten: a second run on the
    same day is refused instead of silently replacing a hash that may already be public."""
    folder = out_dir / forecast_date.isoformat()
    if folder.exists() and any(folder.iterdir()):
        raise SystemExit(f"{folder} already exists: a forecast is never overwritten")
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def export(conn, out_dir: pathlib.Path, forecast_date: date | None = None) -> dict:
    import exploit_model as E
    import exploit_score as XS
    S = E.load_static(conn)
    epss, as_of = XS.epss_arrays(conn, S)
    forecast_date = forecast_date or date.today()
    predict_fn, tag = XS.load_model(MODEL_DIR)
    X, _, _, rows = E.snapshot(S, as_of, None, epss=epss)
    scores = np.asarray(predict_fn(X), dtype=float)
    pct = E.rank01(scores).astype(float)
    e, p = epss[0], epss[1]
    ids = [S["ids"][r] for r in rows]
    table = ranking_rows(ids, scores, pct, [float(e[r]) for r in rows], [float(p[r]) for r in rows],
                         [float(S["cvss"][r]) for r in rows])
    folder = new_forecast_folder(out_dir, forecast_date)
    ranking = folder / "ranking.csv.gz"
    write_gz_csv(ranking, COLUMNS, table)
    kev_n = int((S["kev_day"] <= E._day(as_of)).sum())
    meta = {
        "forecast_date": forecast_date.isoformat(), "horizon_days": HORIZON_DAYS,
        "outcome": "added to CISA KEV in (forecast_date, forecast_date + 90 days]",
        "model": tag, "model_sha256": model_hash(), "population": len(ids),
        "feeds": {"epss_score_date": str(as_of), "kev_entries": kev_n, "nvd_cves": len(S["ids"]),
                  "exploitdb_cve_refs": int(S["ex"].shape[0]), "github_poc_repos_counted": int(S["poc"].shape[0]),
                  "synced_at": feed_sync_times(conn)},
        "ranking_file": "ranking.csv.gz", "ranking_sha256": sha256_file(ranking),
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "top_25_why": top_signals(S, rows, X, E.feature_names(), scores),
    }
    (folder / "meta.json").write_text(json.dumps(meta, indent=1))
    meta_hash = sha256_file(folder / "meta.json")
    ledger = out_dir / LEDGER
    if not ledger.exists():
        ledger.write_text(LEDGER_HEADER)
    with ledger.open("a") as fh:
        fh.write(f"| {forecast_date} | {meta['feeds']['epss_score_date']} | {len(ids):,} | "
                 f"`{meta['ranking_sha256']}` | `{meta_hash}` | `{meta['model_sha256'][:16]}…` |\n")
    return {**{k: meta[k] for k in ("forecast_date", "population", "ranking_sha256", "model_sha256")},
            "meta_sha256": meta_hash, "folder": str(folder)}


LEDGER_HEADER = """# VYREX sealed-envelope forecast: ledger

Each line commits to one weekly forecast BEFORE its outcome exists. The ranking file and
its metadata are hashed with SHA-256; anyone holding the files can recompute the hashes.
Rules: docs/FORECAST-PREREGISTRATION.md. A missed week is recorded as missed, never
backfilled. The model is frozen (exploit-model-v3); a new model may run beside it, never
replace it.

| Forecast date | EPSS/feed date | CVEs ranked | ranking.csv.gz SHA-256 | meta.json SHA-256 | Model SHA-256 |
|---|---|---|---|---|---|
"""


# ------------------------------------------------------------- reveal ---
def recall_at_rank(pos_ranks: list[int], n: int, k: int) -> float | None:
    """Share of positives ranked within the top k of n (ranks 1-based)."""
    if not pos_ranks:
        return None
    return sum(1 for r in pos_ranks if r <= k) / len(pos_ranks)


def baseline_ranks(rows: list[dict], key: str) -> dict[str, float]:
    """1-based ranks by a baseline column, descending; a missing value ranks last; tied
    values share their mean rank (no lucky order inside a tie)."""
    vals = []
    for r in rows:
        try:
            vals.append(float(r[key]))
        except (TypeError, ValueError):
            vals.append(-1.0)
    order = sorted(range(len(rows)), key=lambda i: -vals[i])
    ranks: dict[str, float] = {}
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and vals[order[j + 1]] == vals[order[i]]:
            j += 1
        mean_rank = (i + 1 + j + 1) / 2
        for t in range(i, j + 1):
            ranks[rows[order[t]]["cve_id"]] = mean_rank
        i = j + 1
    return ranks


def score_forecast(rows: list[dict], kev_added: dict[str, date], fdate: date) -> dict:
    """Recall at the pre-registered cut-offs for the model, EPSS and CVSS on one forecast."""
    end = fdate + timedelta(days=HORIZON_DAYS)
    n = len(rows)
    positives = {r["cve_id"]: kev_added[r["cve_id"]] for r in rows
                 if r["cve_id"] in kev_added and fdate < kev_added[r["cve_id"]] <= end}
    model_rank = {r["cve_id"]: int(r["rank"]) for r in rows}
    ranks = {"model": model_rank, "epss": baseline_ranks(rows, "epss"), "cvss": baseline_ranks(rows, "cvss")}
    cuts = {name: max(1, math.ceil(f * n)) for name, f in TOP_FRACS.items()}
    cuts["top_100"] = 100
    out = {"forecast_date": fdate.isoformat(), "window_end": end.isoformat(), "population": n,
           "positives": len(positives), "rankers": {}}
    for name, rk in ranks.items():
        pr = [rk[c] for c in positives]
        out["rankers"][name] = {cut: recall_at_rank(pr, n, k) for cut, k in cuts.items()}
    caught = [(positives[c] - fdate).days for c in positives if model_rank[c] <= cuts["top_1pct"]]
    out["model_lead_days_median_top1pct"] = float(np.median(caught)) if caught else None
    out["positives_detail"] = sorted(
        ({"cve_id": c, "kev_added": positives[c].isoformat(), "model_rank": model_rank[c],
          "epss_rank": ranks["epss"][c], "cvss_rank": ranks["cvss"][c]} for c in positives),
        key=lambda d: d["model_rank"])
    return out


def sign_test_p(wins: int, losses: int) -> float | None:
    """Two-sided exact sign test (ties excluded), the pre-registered across-forecast test."""
    n = wins + losses
    if n == 0:
        return None
    k = min(wins, losses)
    p = sum(math.comb(n, i) for i in range(0, k + 1)) / 2 ** n
    return min(1.0, 2 * p)


def reveal(conn, out_dir: pathlib.Path, today: date | None = None) -> dict:
    today = today or date.today()
    kev_added = {cve: (d if isinstance(d, date) else date.fromisoformat(str(d)))
                 for cve, d in conn.execute("SELECT cve_id, date_added FROM kev").fetchall()}
    results, pending, bad = [], [], []
    for folder in sorted(p for p in out_dir.iterdir() if p.is_dir()):
        meta_path, ranking = folder / "meta.json", folder / "ranking.csv.gz"
        if not (meta_path.exists() and ranking.exists()):
            continue
        meta = json.loads(meta_path.read_text())
        if sha256_file(ranking) != meta["ranking_sha256"]:
            bad.append(folder.name)                         # never score a file that changed
            continue
        fdate = date.fromisoformat(meta["forecast_date"])
        if fdate + timedelta(days=HORIZON_DAYS) > today:
            pending.append({"forecast_date": fdate.isoformat(),
                            "window_closes": (fdate + timedelta(days=HORIZON_DAYS)).isoformat()})
            continue
        results.append(score_forecast(read_gz_csv(ranking), kev_added, fdate))
    summary = {"scored_at": today.isoformat(), "closed": len(results), "pending": pending, "hash_mismatch": bad}
    if results:
        def mean(name, cut):
            v = [r["rankers"][name][cut] for r in results if r["rankers"][name][cut] is not None]
            return float(np.mean(v)) if v else None
        summary["mean_recall"] = {name: {cut: mean(name, cut) for cut in ("top_1pct", "top_0.1pct", "top_100")}
                                  for name in ("model", "epss", "cvss")}
        w = sum(1 for r in results if (r["rankers"]["model"]["top_1pct"] or 0) > (r["rankers"]["epss"]["top_1pct"] or 0))
        lo = sum(1 for r in results if (r["rankers"]["model"]["top_1pct"] or 0) < (r["rankers"]["epss"]["top_1pct"] or 0))
        summary["sign_test_top1pct_model_vs_epss"] = {"model_better": w, "epss_better": lo,
                                                      "p_two_sided": sign_test_p(w, lo)}
        summary["forecasts"] = results
    (out_dir / "REVEAL.json").write_text(json.dumps(summary, indent=1))
    return summary


# --------------------------------------------------------------- main ---
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["freeze", "export", "reveal"])
    ap.add_argument("--out", type=pathlib.Path, default=pathlib.Path("/forecasts"))
    ap.add_argument("--date", type=lambda s: date.fromisoformat(s), default=None)
    args = ap.parse_args()
    if args.cmd == "freeze":
        print(model_hash())
        return 0
    import psycopg

    from run import dsn
    with psycopg.connect(dsn(), autocommit=True) as conn:
        out = export(conn, args.out, args.date) if args.cmd == "export" else reveal(conn, args.out, args.date)
    print(json.dumps({k: v for k, v in out.items() if k != "forecasts"}, indent=1, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
