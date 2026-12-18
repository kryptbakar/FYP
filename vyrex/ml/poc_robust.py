"""FR-RSK-04 (a): an exploitation model hardened against fabricated proof-of-concept repositories.

    python ml/poc_robust.py --epss-dir D --exploitdb F --poc F \
        --v3-report ml/models/exploit-model-v3-eval/report.json --out ml/models/exploit-model-v3h-eval

The threat. Three of the v3 model's signals (n_poc, n_poc_90d, days_since_poc) count public
GitHub repositories from nomi-sec/PoC-in-GitHub. Anyone can create such a repository in a
minute, so anyone can move a CVE up VYREX's exploitation ranking: to waste a defender's patch
budget on a decoy, or to bury a real priority under decoys.

The attack simulated here is the strongest one the PoC rule (`exploit_model.poc_filter`)
allows. For each target CVE, k = 1..5 repositories are created `offset` days before the
snapshot (offset in OFFSETS). Each repository names the CVE, is dedicated to it, and was
created no more than 30 days before NVD publication, so every one passes the filter. The
attack edits the three PoC features exactly as the real index would, and nothing else. A
target counts as PROMOTED if any (k, offset) puts it into the top 1% of the snapshot,
ranked against the unattacked population. Targets are a seeded sample of TARGETS CVEs per
snapshot that are not exploited within the horizon and not already in the clean top 1%.
EPSS is held at its historical value. In reality EPSS also reads GitHub exploit code, so the
simulation UNDERSTATES the attack on every variant, including the hardened one.

Variants (each uses the v3 recipe: the same three selected configurations, the same purged
monthly training and the same feature set, minus or plus the change named):
  v3            the recipe as shipped (the frozen production model is never changed);
  drop          no PoC features;
  cap1          PoC presence only: counts capped at 1;
  corroborated  PoC features count only for CVEs that already have moderated exploit code
                (Exploit-DB or Metasploit) by T; a GitHub repository alone moves nothing;
  adv           adversarial training: a copy of ADV_RATE of the training negatives, each
                with k ~ U{1..5} fabricated repositories at a random offset, label 0.

SELECTION RULE (fixed before any run; 2023 only, as for v3): each variant is trained on the
v3 selection data (snapshots whose labels end before 2023-01-01). It is scored on the four
2023 quarterly snapshots with the three configurations, one seed each. A variant is
ELIGIBLE if its mean recall@1% is at least the v3 recipe's minus 0.03 (the FR tolerance).
The chosen variant is the eligible one with the lowest attack promotion rate. Rates within
0.5 percentage points count as equal: higher recall@1% wins, then the simpler variant
(order: drop, cap1, corroborated, adv). If no variant promotes fewer CVEs than v3, the
result is "no hardened model".

TEST (each scored once): protocol A trains on data before 2024 and tests the 2024
quarterlies; protocol B trains on data before 2025 and tests 2025. The v3 recipe and the
chosen variant each get the full 3 configurations x 3 seeds. FR fit, in both years:
promoted(hardened) <= 0.5 x promoted(v3), and recall@1%(hardened) >= recall@1%(v3) - 0.03.
"""
from __future__ import annotations

import argparse
import gc
import json
import os
import pathlib
import sys
import time
from datetime import date

import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import exploit_model as E  # noqa: E402
import exploit_model_v3 as V3  # noqa: E402

POC = ("n_poc", "n_poc_90d", "days_since_poc")
KS = (1, 2, 3, 4, 5)
OFFSETS = (1, 14, 45, 89)
TARGETS = 2000
ADV_RATE = 0.10
TOP = 0.01
TOL = 0.03
TIE = 0.005
ORDER = ("drop", "cap1", "corroborated", "adv")
VARIANTS = ("v3",) + ORDER


# ------------------------------------------------------------ pure parts ---
def cols() -> dict[str, int]:
    return {n: i for i, n in enumerate(E.feature_names())}


def inject(X: np.ndarray, k: int, offset: int, col: dict | None = None) -> np.ndarray:
    """X as it would be if k fabricated repositories had been created `offset` days before T.

    A repository passes poc_filter only if created no earlier than 30 days before NVD
    publication. age_days = T - publication, so the attack is possible only where
    offset <= age_days + 30. Other rows are returned unchanged."""
    col = col or cols()
    Xa = X.copy()
    ok = offset <= Xa[:, col["age_days"]] + E.POC_MAX_EARLY_DAYS
    Xa[ok, col["n_poc"]] += k
    if offset < 90:
        Xa[ok, col["n_poc_90d"]] += k
    ds = Xa[:, col["days_since_poc"]]
    Xa[:, col["days_since_poc"]] = np.where(ok, np.where(np.isnan(ds), offset, np.minimum(ds, offset)), ds)
    return Xa


def transform(X: np.ndarray, variant: str, col: dict | None = None) -> np.ndarray:
    """The variant's view of X (training and scoring alike). `drop` is a feature mask instead."""
    col = col or cols()
    if variant == "cap1":
        X = X.copy()
        for f in ("n_poc", "n_poc_90d"):
            X[:, col[f]] = np.minimum(X[:, col[f]], 1)
    elif variant == "corroborated":
        X = X.copy()
        alone = ~(X[:, col["n_exploits"]] > 0)
        X[alone, col["n_poc"]] = 0
        X[alone, col["n_poc_90d"]] = 0
        X[alone, col["days_since_poc"]] = np.nan
    return X


def mask_for(variant: str, base_mask: np.ndarray) -> np.ndarray:
    names = E.feature_names()
    if variant == "drop":
        return base_mask & np.array([n not in POC for n in names])
    return base_mask


def augment(X, y, w, qid, rng: np.random.Generator, rate: float = ADV_RATE, col: dict | None = None):
    """Adversarial training rows: copies of a random `rate` of the negatives, each given
    k ~ U{1..5} fabricated repositories at a random offset in 1..89 days, label 0."""
    col = col or cols()
    pick = np.where((y == 0) & (rng.random(len(y)) < rate))[0]
    Xa = X[pick].copy()
    ks = rng.integers(1, 6, len(pick))
    offs = rng.integers(1, 90, len(pick))
    for k in np.unique(ks):
        for o in np.unique(offs[ks == k]):
            r = np.where((ks == k) & (offs == o))[0]
            Xa[r] = inject(Xa[r], int(k), int(o), col)
    return (np.vstack([X, Xa]), np.concatenate([y, np.zeros(len(pick), y.dtype)]),
            np.concatenate([w, w[pick]]), np.concatenate([qid, qid[pick]]))


def max_rank(sorted_clean: np.ndarray, s: np.ndarray) -> np.ndarray:
    """Share of the clean population scoring <= s (ties count in the CVE's favour)."""
    return np.searchsorted(sorted_clean, s, side="right") / len(sorted_clean)


def promoted(clean: list[np.ndarray], attacked: list[list[np.ndarray]], targets: np.ndarray,
             top: float = TOP) -> np.ndarray:
    """Which targets any attack moves into the top `top` of the snapshot.

    clean: one raw score array per ensemble member (the whole snapshot).
    attacked: per attack, one raw score array per member for the target rows.
    The ensemble score is the members' mean rank, as v3 serves it. Attacked scores are ranked
    against the UNATTACKED population, so one target is attacked at a time."""
    srt = [np.sort(c) for c in clean]
    z = np.mean([max_rank(s, c) for s, c in zip(srt, clean)], axis=0)
    k = max(1, int(np.ceil(top * len(z))))
    thr = np.sort(z)[-k]
    hit = np.zeros(len(targets), bool)
    for per_member in attacked:
        za = np.mean([max_rank(s, a) for s, a in zip(srt, per_member)], axis=0)
        hit |= za >= thr
    return hit


def choose(val: dict) -> str | None:
    """The selection rule (module docstring). val[variant] = {"recall": r, "promoted": p}."""
    floor = val["v3"]["recall"] - TOL
    ok = [v for v in ORDER if v in val and val[v]["recall"] >= floor and val[v]["promoted"] < val["v3"]["promoted"]]
    if not ok:
        return None
    best = min(val[v]["promoted"] for v in ok)
    tied = [v for v in ok if val[v]["promoted"] <= best + TIE]
    return sorted(tied, key=lambda v: (-round(val[v]["recall"], 6), ORDER.index(v)))[0]


def fits(test: dict) -> dict:
    """FR-RSK-04 (a) fit for one test year. test[variant] = {"recall": r, "promoted": p}."""
    h, b = test["hardened"], test["v3"]
    return {"promoted_at_most_half": h["promoted"] <= 0.5 * b["promoted"],
            "recall_within_0.03": h["recall"] >= b["recall"] - TOL}


# ----------------------------------------------------------------- main ---
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--epss-dir", type=pathlib.Path, required=True)
    ap.add_argument("--exploitdb", type=pathlib.Path, required=True)
    ap.add_argument("--poc", type=pathlib.Path, required=True)
    ap.add_argument("--v3-report", type=pathlib.Path, required=True)
    ap.add_argument("--out", type=pathlib.Path, default=pathlib.Path("ml/models/exploit-model-v3h-eval"))
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--seed", type=int, default=20261219)
    ap.add_argument("--stages", default="select,A,B")
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    log = (args.out / "run.log").open("a")
    t0 = time.time()

    def say(*a):
        msg = " ".join(str(x) for x in a) + f" [{time.time() - t0:.0f}s]"
        print(msg, flush=True); log.write(msg + "\n"); log.flush()

    import psycopg
    dsn = (f"host={os.getenv('POSTGRES_HOST', 'postgres')} dbname={os.getenv('POSTGRES_DB', 'soc_central')} "
           f"user={os.getenv('POSTGRES_USER', 'soc')} password={os.getenv('POSTGRES_PASSWORD', '')}")
    with psycopg.connect(dsn) as conn:
        S = E.load_static(conn, args.exploitdb, args.poc)
    names = E.feature_names()
    col = cols()
    leak = np.array([not (n.startswith("kw_") and n[3:] in E.LEAKY) for n in names])
    rep = json.loads(args.v3_report.read_text())
    members = rep["selection"]["chosen"]["members"]
    params = {j: rep["selection"]["trials"][j]["params"] for j in members}
    rng = np.random.default_rng(args.seed)
    say(f"v3 configurations {members}; variants {VARIANTS}; k {KS}; offsets {OFFSETS}; {TARGETS} targets/snapshot")

    def stack(Ts):
        Ts = [T for T in Ts if V3.have(args.epss_dir, T)]
        parts = [E.snapshot(S, T, args.epss_dir, rng, V3.NEG_RATE) for T in Ts]
        qid = np.concatenate([np.full(len(p[1]), k, np.int32) for k, p in enumerate(parts)])
        return (np.vstack([p[0] for p in parts]), np.concatenate([p[1] for p in parts]),
                np.concatenate([p[2] for p in parts]), qid)

    def train(variant, data, seeds):
        X, y, w, q = data
        if variant == "adv":
            X, y, w, q = augment(X, y, w, q, np.random.default_rng(args.seed + 7), col=col)
        Xt = transform(X, variant, col)
        m = mask_for(variant, leak)
        out = []
        for j in members:
            p = {k: v for k, v in params[j].items() if k != "rounds"}
            for s in range(seeds):
                out.append(V3.fit(Xt, y, w, q, p, params[j]["rounds"], m, seed=1000 * j + s))
        V3.free_matrices()
        del Xt
        gc.collect()
        return out

    def evaluate(variant, models, snaps, srng):
        """Mean recall@1% over the snapshots, and the share of sampled targets promoted."""
        ys, zs, hits, n_t, by_k = [], [], 0, 0, np.zeros(len(KS))
        for X, y in snaps:
            Xv = transform(X, variant, col)
            clean = [E.predict(m, Xv) for m in models]
            ys.append(y); zs.append(V3.ens_rank(clean))
            srt = [np.sort(c) for c in clean]
            z = np.mean([max_rank(s, c) for s, c in zip(srt, clean)], axis=0)
            thr = np.sort(z)[-max(1, int(np.ceil(TOP * len(z))))]
            cand = np.where((y == 0) & (z < thr))[0]
            tg = np.sort(srng.choice(cand, min(TARGETS, len(cand)), replace=False))
            hit_any = np.zeros(len(tg), bool)
            for ki, k in enumerate(KS):
                att = [[E.predict(m, transform(inject(X[tg], k, o, col), variant, col)) for m in models] for o in OFFSETS]
                h = promoted(clean, att, tg)
                by_k[ki] += h.sum()
                hit_any |= h
            hits += int(hit_any.sum()); n_t += len(tg)
        r = E.pooled_metrics(ys, zs)
        return {"recall": float(r["recall_top1pct_mean"]), "pr_auc": float(r["pr_auc_mean"]),
                "promoted": hits / n_t, "promoted_n": hits, "targets": n_t,
                "promoted_by_k": {str(k): float(c / n_t) for k, c in zip(KS, by_k)}}

    stages = set(args.stages.split(","))
    out_path = args.out / "report.json"
    report = json.loads(out_path.read_text()) if out_path.exists() else {}

    if "select" in stages:
        data = stack(V3.purged(V3.SEL_VAL[0]))
        snaps = [E.snapshot(S, T, args.epss_dir)[:2] for T in V3.SEL_VAL]
        say(f"[select] train {len(data[1])} rows / {int(data[1].sum())} pos; val 2023 {sum(len(y) for _, y in snaps)} rows")
        val = {}
        for v in VARIANTS:
            models = train(v, data, 1)
            val[v] = evaluate(v, models, snaps, np.random.default_rng(args.seed + 1))
            say(f"[select] {v:13s} r@1% {val[v]['recall']:.3f} PR-AUC {val[v]['pr_auc']:.4f} "
                f"promoted {val[v]['promoted']:.3f} ({val[v]['promoted_n']}/{val[v]['targets']}) by k {val[v]['promoted_by_k']}")
            del models; gc.collect()
        chosen = choose(val)
        say(f"[select] chosen: {chosen}")
        report["selection"] = {"val_2023": val, "chosen": chosen}
        out_path.write_text(json.dumps(report, indent=1))
        del data, snaps; gc.collect()

    chosen = report.get("selection", {}).get("chosen")
    for proto, test_T in V3.TESTS.items():
        if proto not in stages:
            continue
        if chosen is None:
            say(f"[{proto}] no hardened variant was chosen on 2023; nothing to test")
            break
        data = stack(V3.purged(test_T[0]))
        say(f"[{proto}] train {len(data[1])} rows / {int(data[1].sum())} pos")
        snaps = [E.snapshot(S, T, args.epss_dir)[:2] for T in test_T]
        res = {}
        for v in ("v3", chosen):
            models = train(v, data, args.seeds)
            res["v3" if v == "v3" else "hardened"] = {"variant": v, **evaluate(v, models, snaps, np.random.default_rng(args.seed + 2))}
            r = res["v3" if v == "v3" else "hardened"]
            say(f"[{proto}] {v:13s} r@1% {r['recall']:.3f} PR-AUC {r['pr_auc']:.4f} promoted {r['promoted']:.3f} "
                f"({r['promoted_n']}/{r['targets']}) by k {r['promoted_by_k']}")
            del models; gc.collect()
        res["fit"] = fits(res)
        say(f"[{proto}] fit: {res['fit']}")
        report.setdefault("tests", {})[proto] = {"test": [str(t) for t in test_T], **res}
        out_path.write_text(json.dumps(report, indent=1))
        del data, snaps; gc.collect()
    say("done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
