"""The fusion labelling kit, on made-up labels: arithmetic, blindness and refusals."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "eval/fusion"))
import pairs as P  # noqa: E402

FINDINGS = json.loads((ROOT / "ml/tests/fixtures/fusion_labeled.json").read_text())["findings"]
PLAN = {"seed": 1, "population": {"joined": 100, "candidate": 1000},
        "pairs": [{"a": 1, "b": 2, "stratum": "joined"}] * 100 + [{"a": 1, "b": 3, "stratum": "candidate"}] * 100}


def lab(name, joined_same, cand_same):
    d = {str(i): "same" if i < joined_same else "different" for i in range(100)}
    return {"seed": 1, "labeller": name, "labels": d | {str(100 + i): "same" if i < cand_same else "different" for i in range(100)}}


def test_recall_uses_the_true_size_of_each_stratum():
    r = P.score(PLAN, [lab("a", 96, 1), lab("b", 96, 1)], boots=200)
    assert r["precision"] == 0.96 and r["recall"] == round(96 / (96 + 10), 4) and r["nfr_acc_02"] == "met" and r["kappa"] == 1.0
    assert r["precision_95"][0] < 0.96 < r["precision_95"][1]
    assert P.score(PLAN, [lab("a", 96, 5), lab("b", 96, 5)], boots=50)["nfr_acc_02"] == "not met"


def test_disagreements_are_left_out_until_someone_settles_them():
    files = [lab("a", 96, 1), lab("b", 95, 1)]
    r = P.score(PLAN, files, boots=50)
    assert r["undecided_pairs"] == [96] and r["nfr_acc_02"].startswith("not judged")
    assert P.score(PLAN, files, {"95": "same"}, boots=50)["pairs_labelled"] == 200


def test_one_person_or_a_foreign_file_is_not_enough():
    assert P.score(PLAN, [lab("a", 96, 1)], boots=50)["nfr_acc_02"].startswith("not judged")
    with pytest.raises(ValueError):
        P.score(PLAN, [lab("a", 96, 1), lab("a", 96, 1)])
    with pytest.raises(ValueError):
        P.score(PLAN, [lab("a", 96, 1) | {"seed": 2}])


def test_the_page_escapes_alert_text_and_hides_the_stratum():
    rows = [dict(f) for f in FINDINGS]
    for f in rows:
        f |= {"title": "<script>alert(1)</script>", "asset_id": "h", "cve_id": "CVE-1"}
    plan = P.sample(rows, 40, 3)
    text = P.page(plan, rows)
    assert plan["population"]["joined"] and plan["population"]["candidate"] and len(plan["pairs"]) <= 40
    assert "<script>alert(1)" not in text and "candidate" not in text and "stratum" not in text
    assert plan == P.sample(rows, 40, 3)
