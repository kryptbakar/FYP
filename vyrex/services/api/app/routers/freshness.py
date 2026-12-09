"""Intel age and what it costs (innovation B2, "the price of the air gap").

An air-gapped site knows only what its last feed update carried in. This reports how old each
mirrored feed is and, from the staleness replay (ml/staleness.py), what an update that old is
measured to cost: the exploitation model's recall at the top 1%, per test year, interpolated
linearly between the measured lags (0, 1, 7, 14, 30, 60, 90 days). Beyond 90 days the cost is
not measured, and the response says so instead of extrapolating.
"""
from __future__ import annotations

import json
import pathlib
from datetime import datetime, timezone

from fastapi import APIRouter

from .. import db

router = APIRouter(tags=["intel"])

COST = json.loads((pathlib.Path(__file__).resolve().parents[1] / "data" / "staleness_cost.json").read_text())
# The feeds the exploitation forecast depends on; the oldest of them sets the site's lag.
FORECAST_FEEDS = ("kev", "epss", "nvd", "exploit", "poc")


def recall_at_lag(lag_days: float, year: str) -> float | None:
    """Model recall@1% for a site `lag_days` stale, linear between measured lags; None past 90."""
    pts = sorted((int(k), v["model"]) for k, v in COST["years"][year].items())
    if lag_days < 0 or lag_days > pts[-1][0]:
        return None
    for (l0, r0), (l1, r1) in zip(pts, pts[1:]):
        if l0 <= lag_days <= l1:
            return round(r0 + (r1 - r0) * (lag_days - l0) / (l1 - l0), 3)
    return pts[0][1]


def cost_summary(lag_days: float) -> dict:
    out = {}
    for y in sorted(COST["years"]):
        fresh = COST["years"][y]["0"]["model"]
        now = recall_at_lag(lag_days, y)
        out[y] = {"fresh": fresh, "at_this_age": now,
                  "lost_points": None if now is None else round((fresh - now) * 100, 1),
                  "fresh_epss_baseline": COST["years"][y]["0"]["epss"]}
    return out


@router.get("/intel/freshness", summary="B2: age of each mirrored feed and the measured recall cost of that age")
async def freshness() -> dict:
    have = await db.fetch_one("SELECT to_regclass('public.feed_sync_log') IS NOT NULL AS ok")
    rows = await db.fetch("SELECT feed, rows, mode, synced_at FROM feed_sync_log ORDER BY feed") if have and have["ok"] else []
    now = datetime.now(timezone.utc)
    feeds = []
    for r in rows:
        age = (now - r["synced_at"]).total_seconds() / 86400 if r["synced_at"] else None
        feeds.append({**r, "age_days": None if age is None else round(age, 2)})
    ages = [f["age_days"] for f in feeds if f["feed"] in FORECAST_FEEDS and f["age_days"] is not None]
    lag = max(ages) if ages else None
    return {
        "feeds": feeds,
        "forecast_lag_days": lag,
        "oldest_forecast_feed": max((f for f in feeds if f["feed"] in FORECAST_FEEDS and f["age_days"] is not None),
                                    key=lambda f: f["age_days"], default={}).get("feed"),
        "cost": None if lag is None else cost_summary(lag),
        "measured_up_to_days": max(int(k) for k in next(iter(COST["years"].values()))),
        "method": COST["metric"], "source": COST["source"], "note": COST["note"],
    }
