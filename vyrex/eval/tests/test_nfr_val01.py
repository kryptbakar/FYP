"""NFR-VAL-01 additions to eval/score_labels.py: two-labeller κ, adjudicated gold, NDCG and
bootstrap 95% intervals. Synthetic labels only (none exist yet). Every expected value is
worked by hand in the comment beside it, not copied from a first run (test_metrics.py rule).
"""
from __future__ import annotations

import math
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import score_labels as sl  # noqa: E402

E, M, D, I = "ESCALATE", "MONITOR", "DISMISS", "INSUFFICIENT_EVIDENCE"


def lab(disp, sev="HIGH"):
    return {"disposition": disp, "severity": sev}


# --- κ between two labellers ----------------------------------------------

def test_perfect_agreement_gives_kappa_one_and_a_degenerate_interval():
    pairs = [(E, E), (M, M), (D, D), (I, I)] * 5
    ci = sl.kappa_ci(pairs)
    assert ci["point"] == pytest.approx(1.0)
    assert ci["lo"] == pytest.approx(1.0) and ci["hi"] == pytest.approx(1.0)
    assert sl.kappa_fit(ci) == "MET"


def test_kappa_by_hand_and_fit_verdict():
    # (E,E)x3 (E,M)x1 (M,M)x3 (M,E)x1 (D,D)x2, n 10. po = 8/10 = .8.
    # A: E4 M4 D2; B: E4 M4 D2. pe = .4*.4 + .4*.4 + .2*.2 = .36.
    # κ = (.8 - .36) / (1 - .36) = .44 / .64 = .6875 -> fit (≥ .6) met on the point estimate.
    pairs = [(E, E)] * 3 + [(E, M)] + [(M, M)] * 3 + [(M, E)] + [(D, D)] * 2
    ci = sl.kappa_ci(pairs)
    assert ci["point"] == pytest.approx(0.6875)
    assert ci["lo"] <= ci["point"] <= ci["hi"]
    # n = 10 is far too few for the interval to clear .6, and the verdict must say so.
    assert ci["lo"] < 0.6
    assert sl.kappa_fit(ci).startswith("MET (point estimate")
    assert sl.kappa_fit({"point": 0.55, "lo": 0.3, "hi": 0.7}) == "NOT MET"


# --- adjudicated gold -------------------------------------------------------

def test_build_gold_follows_the_rules():
    a = {"1": lab(E, "HIGH"), "2": lab(M, "LOW"), "3": lab(D, "LOW"), "4": lab(E, "CRITICAL"),
         "5": lab(I, "MEDIUM")}
    b = {"1": lab(E, "HIGH"), "2": lab(E, "LOW"), "3": lab(D, "MEDIUM"), "4": lab(M, "HIGH")}
    adj = {"1": {"label": M, "severity": "", "reason": ""},      # overrules an agreement: ignored
           "2": {"label": M, "severity": "", "reason": ""},      # disposition disagreement
           "3": {"label": D, "severity": "LOW", "reason": ""}}   # severity-only disagreement
    gold, s = sl.build_gold(a, b, adj)
    assert gold["1"] == {"disposition": E, "severity": "HIGH", "source": "agreed"}
    assert gold["2"] == {"disposition": M, "severity": "LOW", "source": "adjudicated"}
    assert gold["3"] == {"disposition": D, "severity": "LOW", "source": "agreed"}
    assert "4" not in gold and s["unresolved"] == ["4"]          # no row: never guessed
    assert "5" not in gold and s["only_one_labeller"] == ["5"]
    assert s["ignored_overrides"] == ["1"]
    assert (s["agreed"], s["adjudicated"]) == (2, 1)


def test_unadjudicated_severity_disagreement_leaves_severity_blank():
    gold, _ = sl.build_gold({"1": lab(E, "HIGH")}, {"1": lab(E, "LOW")}, {})
    assert gold["1"] == {"disposition": E, "severity": "", "source": "agreed"}


def test_load_adjudication(tmp_path):
    p = tmp_path / "adjudication-20261129T142532Z.csv"
    p.write_text("case_id,label,severity,reason\n2,escalate,,first\n2,MONITOR,LOW,superseded\n3,,,\n",
                 encoding="utf-8")
    adj = sl.load_adjudication(p)
    assert adj == {"2": {"label": M, "severity": "LOW", "reason": "superseded"}}   # last row wins
    p.write_text("case_id,label\n1,URGENT\n", encoding="utf-8")
    with pytest.raises(ValueError):
        sl.load_adjudication(p)


# --- NDCG ---------------------------------------------------------------

def test_ndcg_by_hand():
    # gold E(3) M(1) D(0) I(2); system says M/HIGH, E/HIGH, D/LOW, I/MEDIUM.
    # system order: E(gold 1), I(gold 2), M(gold 3), D(gold 0)
    # DCG  = 1/1 + 2/log2 3 + 3/2 + 0 = 1 + 1.2618595 + 1.5 = 3.7618595
    # IDCG = 3/1 + 2/log2 3 + 1/2 + 0 = 3 + 1.2618595 + 0.5 = 4.7618595 -> NDCG .789998
    items = [(sl.system_rank_key(M, "HIGH"), 3), (sl.system_rank_key(E, "HIGH"), 1),
             (sl.system_rank_key(D, "LOW"), 0), (sl.system_rank_key(I, "MEDIUM"), 2)]
    assert sl.ndcg(items) == pytest.approx(3.7618595 / 4.7618595, abs=1e-6)


def test_ndcg_perfect_order_is_one():
    items = [(sl.system_rank_key(d, "HIGH"), sl.RELEVANCE[d]) for d in (E, I, M, D, E)]
    assert sl.ndcg(items) == pytest.approx(1.0)


def test_ndcg_ties_take_the_mean_discount():
    # Both E/HIGH (tied), gold 3 and 0. Ranks 1-2 discounts 1 and 1/log2 3 = .6309298;
    # mean .8154649. DCG = 3 * .8154649 = 2.4463946; IDCG = 3. NDCG = .8154649,
    # whichever way round the input lists them.
    k = sl.system_rank_key(E, "HIGH")
    expected = (1 + 1 / math.log2(3)) / 2
    assert sl.ndcg([(k, 3), (k, 0)]) == pytest.approx(expected)
    assert sl.ndcg([(k, 0), (k, 3)]) == pytest.approx(expected)


def test_severity_breaks_ties_within_a_disposition():
    # Same disposition; CRITICAL ranks above LOW, so gold 3 first is ideal.
    assert sl.ndcg([(sl.system_rank_key(E, "LOW"), 0), (sl.system_rank_key(E, "CRITICAL"), 3)]) == pytest.approx(1.0)


def test_missing_disposition_ranks_last():
    assert sl.system_rank_key(None, None) < sl.system_rank_key(D, "LOW")


def test_ndcg_undefined_when_every_gold_case_is_dismiss():
    assert sl.ndcg([(sl.system_rank_key(E, "HIGH"), 0), (sl.system_rank_key(M, "LOW"), 0)]) is None
    assert sl.ndcg([]) is None


# --- bootstrap --------------------------------------------------------------

def _synthetic_pairs():
    # 40 cases, roughly 75% right, all four classes present.
    truth = [E, M, D, I] * 10
    pred = [t if i % 4 else (M if t != M else E) for i, t in enumerate(truth)]
    return list(zip(truth, pred))


def test_percentile_interpolates():
    assert sl.percentile([1.0, 2.0, 3.0, 4.0], 0.5) == pytest.approx(2.5)
    assert sl.percentile([1.0, 2.0, 3.0, 4.0], 0.0) == 1.0
    assert sl.percentile([1.0, 2.0, 3.0, 4.0], 1.0) == 4.0


def test_macro_f1_interval_contains_the_point_and_matches_macro_f1():
    pairs = _synthetic_pairs()
    ci = sl.macro_f1_ci(pairs)
    assert ci["point"] == pytest.approx(sl.macro_f1(pairs, sl.DISPOSITIONS))
    assert 0.0 <= ci["lo"] <= ci["point"] <= ci["hi"] <= 1.0
    assert ci["hi"] - ci["lo"] > 0.05            # 40 cases cannot give a narrow interval
    assert ci["n_valid"] == ci["n_resamples"] == sl.BOOTSTRAP_RESAMPLES


def test_ndcg_interval_contains_the_point():
    items = [(sl.system_rank_key(p, "HIGH"), sl.RELEVANCE[t]) for t, p in _synthetic_pairs()]
    ci = sl.ndcg_ci(items)
    assert ci["lo"] <= ci["point"] <= ci["hi"] <= 1.0


def test_bootstrap_is_deterministic_with_the_seed():
    pairs = _synthetic_pairs()
    assert sl.kappa_ci(pairs) == sl.kappa_ci(pairs)
    assert sl.macro_f1_ci(pairs, seed=1) == sl.macro_f1_ci(pairs, seed=1)
    assert sl.macro_f1_ci(pairs, seed=1) != sl.macro_f1_ci(pairs, seed=2)


def test_undefined_resamples_are_dropped_and_counted():
    # gold gain 3 on one case of 10: a resample that misses it has IDCG 0 (None) and is
    # dropped. P(miss) = .9^10 ~ .35, so roughly a third are dropped, never all.
    items = [(sl.system_rank_key(E, "HIGH"), 3)] + [(sl.system_rank_key(M, "LOW"), 0)] * 9
    ci = sl.ndcg_ci(items, n_resamples=500)
    assert 200 < ci["n_valid"] < 500
    assert ci["point"] == pytest.approx(1.0)


# --- report sections ----------------------------------------------------------

def test_intervals_and_two_labeller_sections_render(capsys):
    a = {str(i): lab(d) for i, d in enumerate([E, M, D, I] * 5)}
    b = dict(a)
    b["0"] = lab(M)                                   # one disagreement, adjudicated to E
    gold, stats = sl.build_gold(a, b, {"0": {"label": E, "severity": "", "reason": ""}})
    verdicts = {c: {"disposition": g["disposition"], "severity": "HIGH"} for c, g in gold.items()}
    sl.intervals_section(gold, verdicts)
    sl.two_labeller_section(a, b, {}, stats)
    out = capsys.readouterr().out
    assert "macro-F1 (disposition)   1.000  95% CI [1.000, 1.000]" in out
    assert "NDCG (full queue)        1.000  95% CI [1.000, 1.000]" in out
    assert "gold labels              20  (agreed 19, adjudicated by the supervisor 1)" in out
    assert "fit (kappa >= 0.6)" in out and "NOT MET" not in out


def test_macro_f1_interval_averages_the_same_classes_in_every_resample(monkeypatch):
    """Review finding 2026-12-19: a rare gold class absent from a resample used to shrink the
    average to fewer classes, so the interval mixed different quantities."""
    pairs = [("ESCALATE", "ESCALATE")] * 30 + [("DISMISS", "DISMISS")] * 30 + [("MONITOR", "DISMISS")] * 2
    want = tuple(c for c in sl.DISPOSITIONS if c in {"ESCALATE", "MONITOR", "DISMISS"})
    seen, orig = set(), sl.macro_f1

    def spy(p, classes, over=None):
        seen.add(tuple(over) if over is not None else None)
        return orig(p, classes, over)

    monkeypatch.setattr(sl, "macro_f1", spy)
    ci = sl.macro_f1_ci(pairs, n_resamples=300, seed=1)
    assert seen == {want}
    # MONITOR (2 of 62) is absent from about 1 resample in 8: those score its F1 as 0, so the
    # lower bound sits well under the point estimate instead of near it.
    assert ci["lo"] < ci["point"]
