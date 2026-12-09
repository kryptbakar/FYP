"""The sealed-envelope forecast (ml/forecast.py): hashing, ranking and the reveal analysis."""
from __future__ import annotations

import json
import pathlib
import sys
from datetime import date, timedelta

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import forecast as F  # noqa: E402


def test_model_hash_is_deterministic_and_content_sensitive(tmp_path):
    (tmp_path / "a.json").write_text("one")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.json").write_text("two")
    h1 = F.model_hash(tmp_path)
    assert h1 == F.model_hash(tmp_path)
    (tmp_path / "a.json").write_text("one!")
    assert F.model_hash(tmp_path) != h1


def test_ranking_file_bytes_are_reproducible(tmp_path):
    rows = F.ranking_rows(["CVE-2", "CVE-1", "CVE-3"], [0.5, 0.5, 0.9], [0.5, 0.5, 1.0],
                          [0.1, float("nan"), 0.3], [0.9, float("nan"), 0.95], [7.5, 9.8, 5.0])
    assert [r[1] for r in rows] == ["CVE-3", "CVE-1", "CVE-2"], "score desc, ties by CVE id"
    assert rows[1][4] == "", "missing EPSS stays empty, never 0"
    F.write_gz_csv(tmp_path / "x.csv.gz", F.COLUMNS, rows)
    F.write_gz_csv(tmp_path / "y.csv.gz", F.COLUMNS, rows)
    assert F.sha256_file(tmp_path / "x.csv.gz") == F.sha256_file(tmp_path / "y.csv.gz")


def test_baseline_ties_share_their_mean_rank_and_missing_ranks_last():
    rows = [{"cve_id": "A", "cvss": "9.8"}, {"cve_id": "B", "cvss": "9.8"}, {"cve_id": "C", "cvss": ""},
            {"cve_id": "D", "cvss": "5"}]
    r = F.baseline_ranks(rows, "cvss")
    assert r["A"] == r["B"] == 1.5 and r["D"] == 3 and r["C"] == 4


def _rows(n):
    return [{"rank": str(i + 1), "cve_id": f"CVE-{i:05d}", "epss": str(1 - i / n), "cvss": "5"} for i in range(n)]


def test_score_forecast_counts_only_listings_inside_the_window():
    rows = _rows(1000)
    fdate = date(2026, 12, 1)
    kev = {"CVE-00000": fdate + timedelta(days=10),       # rank 1: inside the top 0.1% and top 1%
           "CVE-00500": fdate + timedelta(days=89),       # rank 501: outside the top 1%
           "CVE-00001": fdate,                            # listed ON the forecast day: not a forecast
           "CVE-00002": fdate + timedelta(days=91)}       # after the window
    out = F.score_forecast(rows, kev, fdate)
    assert out["positives"] == 2
    m = out["rankers"]["model"]
    assert m["top_1pct"] == 0.5 and m["top_0.1pct"] == 0.5 and m["top_100"] == 0.5
    assert out["model_lead_days_median_top1pct"] == 10
    assert out["rankers"]["cvss"]["top_1pct"] == 0.0, "all-tied CVSS ranks at the mean: no lucky order"


def test_sign_test():
    assert F.sign_test_p(10, 0) < 0.01
    assert F.sign_test_p(5, 5) == 1.0
    assert F.sign_test_p(0, 0) is None


class _Conn:
    def __init__(self, kev):
        self.kev = kev

    def execute(self, q):
        class R:
            def __init__(s, rows):
                s.rows = rows

            def fetchall(s):
                return s.rows
        return R(list(self.kev.items()))


def _forecast(out, fdate, rows):
    folder = out / fdate.isoformat()
    folder.mkdir(parents=True)
    F.write_gz_csv(folder / "ranking.csv.gz", F.COLUMNS,
                   [[r["rank"], r["cve_id"], "", "", r["epss"], "", r["cvss"]] for r in rows])
    (folder / "meta.json").write_text(json.dumps({"forecast_date": fdate.isoformat(),
                                                  "ranking_sha256": F.sha256_file(folder / "ranking.csv.gz")}))


def test_reveal_scores_closed_windows_only_and_refuses_changed_files(tmp_path):
    rows = _rows(200)
    _forecast(tmp_path, date(2026, 1, 1), rows)
    _forecast(tmp_path, date(2026, 11, 20), rows)                       # window still open
    _forecast(tmp_path, date(2026, 2, 1), rows)
    with (tmp_path / "2026-02-01" / "ranking.csv.gz").open("ab") as fh:  # tampered after hashing
        fh.write(b"x")
    kev = {"CVE-00000": date(2026, 2, 15)}
    out = F.reveal(_Conn(kev), tmp_path, today=date(2026, 12, 1))
    assert out["closed"] == 1 and out["hash_mismatch"] == ["2026-02-01"]
    assert out["pending"][0]["forecast_date"] == "2026-11-20"
    assert out["forecasts"][0]["rankers"]["model"]["top_1pct"] == 1.0


def test_a_forecast_is_never_overwritten(tmp_path):
    import pytest
    first = F.new_forecast_folder(tmp_path, date(2026, 12, 1))
    (first / "meta.json").write_text("{}")
    with pytest.raises(SystemExit):
        F.new_forecast_folder(tmp_path, date(2026, 12, 1))
    assert (first / "meta.json").read_text() == "{}"
