"""C9: has the data the forecast reads moved away from what it was? (stored on every scoring run)

An air-gapped model is not retrained when the world changes, so somebody has to notice. After
each `exploit-predict` this compares every feature the model reads with a reference taken at
the FIRST run of the same model on this site, using the population stability index (PSI):

    PSI = sum over bins of (now - then) * ln(now / then)

The bins are the reference's deciles, plus one bin for "missing", because a feed that stops
filling a column is the drift that hurts first. 0.10 and 0.25 are the usual rule-of-thumb
limits, not something measured here. PSI says the input changed; it does not say the forecast
became worse. Only outcomes can (the registered forecasts and the monthly recall do that).
"""
from __future__ import annotations

import json
import math

import numpy as np

WATCH, ALERT = 0.10, 0.25
EPS = 1e-4
DDL = """
CREATE TABLE IF NOT EXISTS model_drift (
    id bigserial PRIMARY KEY, model text NOT NULL, run_at timestamptz NOT NULL DEFAULT now(), data_date date,
    n bigint NOT NULL, is_reference boolean NOT NULL DEFAULT false,
    histograms jsonb, features jsonb NOT NULL, worst_psi numeric, status text NOT NULL);
CREATE INDEX IF NOT EXISTS model_drift_latest ON model_drift (model, run_at DESC);
"""


def histogram(x: np.ndarray, edges: list[float] | None = None) -> dict:
    """Shares per bin. Without edges, the deciles of x become the edges (the reference)."""
    x = np.asarray(x, dtype=float)
    ok = x[~np.isnan(x)]
    if edges is None:
        edges = sorted({float(q) for q in np.quantile(ok, np.linspace(0.1, 0.9, 9))}) if len(ok) else []
    # side="left" puts a value equal to an edge below it, so "all zeros" is one bin of its own
    counts = np.bincount(np.searchsorted(edges, ok, side="left"), minlength=len(edges) + 1)
    n = max(len(x), 1)
    return {"edges": edges, "share": [float(c) / n for c in counts], "missing": float(len(x) - len(ok)) / n}


def psi(ref: dict, now: dict) -> float:
    pairs = list(zip(ref["share"] + [ref["missing"]], now["share"] + [now["missing"]], strict=True))
    return sum((b - a) * math.log((b + EPS) / (a + EPS)) for a, b in pairs)


def compare(reference: dict[str, dict], X: np.ndarray, names: list[str]) -> list[dict]:
    """Every feature, worst first. A feature the reference never had is reported, not skipped."""
    out = []
    for j, name in enumerate(names):
        ref = reference.get(name)
        now = histogram(X[:, j], ref["edges"] if ref else None)
        v = psi(ref, now) if ref else None
        out.append({"feature": name, "psi": None if v is None else round(v, 4),
                    "missing_then": ref and round(ref["missing"], 4), "missing_now": round(now["missing"], 4),
                    "status": "new" if v is None else "alert" if v >= ALERT else "watch" if v >= WATCH else "stable"})
    return sorted(out, key=lambda f: -(f["psi"] if f["psi"] is not None else math.inf))


def record(conn, model: str, X: np.ndarray, names: list[str], data_date=None) -> dict:
    """Compare this run with the model's reference and store it; the first run is the reference."""
    with conn.cursor() as cur:
        cur.execute(DDL)
        ref = cur.execute("SELECT histograms, run_at, n FROM model_drift WHERE model = %s AND is_reference "
                          "ORDER BY id LIMIT 1", (model,)).fetchone()
        if ref is None:
            h = {name: histogram(X[:, j]) for j, name in enumerate(names)}
            cur.execute("INSERT INTO model_drift (model, data_date, n, is_reference, histograms, features, worst_psi, status) "
                        "VALUES (%s,%s,%s,true,%s,'[]',0,'reference')", (model, data_date, len(X), json.dumps(h)))
            return {"status": "reference", "n": len(X)}
        feats = compare(ref[0], X, names)
        worst = max((f["psi"] for f in feats if f["psi"] is not None), default=0.0)
        status = "alert" if worst >= ALERT else "watch" if worst >= WATCH else "stable"
        cur.execute("INSERT INTO model_drift (model, data_date, n, features, worst_psi, status) VALUES (%s,%s,%s,%s,%s,%s)",
                    (model, data_date, len(X), json.dumps(feats), worst, status))
    return {"status": status, "worst": feats[:3], "reference_at": str(ref[1]), "n": len(X)}
