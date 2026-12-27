"""ATT&CK coverage: what is watched, what was seen, what is only possible, and never one called another.

Found 2026-12-27: a package with a hole counted as "technique observed", the number was a share of a
20-line lookup table, and 376 running rules counted as nothing.
"""
from __future__ import annotations

import asyncio

import pytest

from app import attack, db
from app.routers import analytics, detrules


def test_the_shipped_table_is_whole_and_follows_replaced_numbers():
    assert len(attack.TECHNIQUES) > 600 and attack.PARENTS > 200 and len(attack.TACTICS) >= 14
    assert attack.name("T1059.004") == "Unix Shell" and attack.tactics("T1059.004") == ["execution"]
    # Rules written for an older ATT&CK keep their place.
    assert attack.current("T1562.001") in attack.TECHNIQUES and attack.name("T1562") and attack.tactics("T1562")
    assert attack.current("t1190") == "T1190" and attack.current("T9999") is None and attack.current(None) is None
    assert "MITRE" in attack.NOTICE


@pytest.fixture
def site(monkeypatch):
    rules = [{"technique": "T1059.004", "title": "Shell from a web server", "file": "a"}, {"technique": "T1059", "title": "Odd shell", "file": "b"},
             {"technique": "T1190", "title": "Web shell", "file": "c"}, {"technique": "T1562.001", "title": "Audit off", "file": "d"}, {"technique": "T9999", "title": "?", "file": "e"}]
    found = [{"attack": "T1059", "tool": "sigma", "asset_id": "h1", "seen": True, "n": 3, "top": 61}, {"attack": "T1059", "tool": "falco", "asset_id": "h2", "seen": True, "n": 1, "top": None},
             {"attack": "T1068", "tool": "agent", "asset_id": "h1", "seen": False, "n": 20, "top": 19}, {"attack": "T1190", "tool": "nuclei", "asset_id": "h1", "seen": False, "n": 2, "top": 80}]

    async def fetch(q, *a):
        return rules if "sensor_rules" in q else found
    monkeypatch.setattr(db, "fetch", fetch)
    return monkeypatch


def test_seen_possible_and_watched_are_three_things(site):
    c = asyncio.run(attack.coverage(True))
    by = {t["technique"]: t for t in c["techniques"]}
    assert by["T1059"]["state"] == "seen" and by["T1059"]["seen"] == 4 and by["T1059"]["hosts"] == 2 and by["T1059"]["rules"] == 2
    assert by["T1059"]["tools"] == ["falco", "sigma"] and by["T1059"]["subs"] == ["T1059.004"]
    assert by["T1190"]["state"] == "possible"                      # a hole, and a rule that watches
    assert by["T1068"]["state"] == "blind"                         # a hole, and nobody watches
    assert by[attack.current("T1562.001").split(".")[0]]["state"] == "watched"
    assert (c["seen"], c["possible"], c["blind"], c["watched"], c["rules"]) == (1, 2, 1, 3, 5) and c["of"] == attack.PARENTS


def test_a_stopped_detector_watches_nothing(site):
    async def stopped():
        return {"alive": False, "why_not": "the detector has stopped"}
    site.setattr(detrules, "_worker", stopped)
    c = asyncio.run(analytics.attack_coverage())
    assert c["watched"] == 0 and c["rules"] == 0 and c["seen"] == 1 and c["blind"] == 2 and c["why_not"] == "the detector has stopped"
