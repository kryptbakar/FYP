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


def test_sample_rows_are_not_called_fresh(monkeypatch):
    """The four sample rows that ship with VYREX read "0 days old, weekly cadence" on the day they were loaded."""
    import asyncio
    from datetime import datetime, timedelta, timezone

    many = {"n": 433_000}

    async def one(q, *a):
        return {"ok": True} if "to_regclass" in q else many

    def feeds(mode, old=0):
        async def rows(q, *a):
            return [{"feed": f, "rows": 4, "mode": mode, "synced_at": datetime.now(timezone.utc), "as_of": datetime.now(timezone.utc) - timedelta(days=old)} for f in F.FORECAST_FEEDS]
        return rows
    monkeypatch.setattr(F.db, "fetch_one", one)
    monkeypatch.setattr(F.db, "fetch", feeds("seed"))
    r = asyncio.run(F.freshness())
    assert r["sample"] and r["cost"] is None

    monkeypatch.setattr(F.db, "fetch", feeds("cache"))
    r = asyncio.run(F.freshness())
    assert not r["sample"] and r["cost"] and not r["partial"]
    # Carried in today, fetched 26 days ago: that is 26 days old.
    monkeypatch.setattr(F.db, "fetch", feeds("cache", 26))
    r = asyncio.run(F.freshness())
    assert round(r["forecast_lag_days"]) == 26 and r["cost"]["2024"]["lost_points"] > 0
    many["n"] = 7_320          # a week's changes: real rows, and nearly every CVE is missing
    assert asyncio.run(F.freshness())["partial"]
