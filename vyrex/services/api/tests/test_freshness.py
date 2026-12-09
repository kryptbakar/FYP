"""B2 intel age: the measured staleness cost is interpolated, never extrapolated."""
from __future__ import annotations

from app.routers import freshness as F


def test_measured_lags_are_returned_exactly():
    for y, table in F.COST["years"].items():
        for lag, v in table.items():
            assert F.recall_at_lag(int(lag), y) == v["model"]


def test_between_lags_is_linear_and_beyond_90_days_is_unknown():
    y = sorted(F.COST["years"])[0]
    t = F.COST["years"][y]
    mid = F.recall_at_lag(10.5, y)
    lo, hi = sorted((t["7"]["model"], t["14"]["model"]))
    assert lo <= mid <= hi
    assert F.recall_at_lag(91, y) is None and F.recall_at_lag(-1, y) is None


def test_cost_summary_reports_points_lost_against_fresh():
    s = F.cost_summary(0)
    assert all(v["lost_points"] == 0 for v in s.values())
    s30 = F.cost_summary(30)
    assert all(v["lost_points"] > 0 for v in s30.values()), "a month-old mirror costs recall"
    assert all(v["at_this_age"] is None for v in F.cost_summary(120).values())
