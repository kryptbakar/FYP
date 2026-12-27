"""Predicted-but-blind (D3, routers/blindspots.py).

The four coverage classes, the "likely" definition (KEV or forecast top slice), that a
DISABLED rule and a Nuclei probe never count as deployed detection, that closed findings
drop out, and the headline's arithmetic.

DB-backed; skips without Postgres. Runs against the throwaway test database; every row it
writes uses CVE ids in the reserved CVE-2099-* range and is deleted afterwards.
"""
from __future__ import annotations

import asyncio
import uuid

import psycopg
import pytest

from app import db, schema
from app.config import settings
from app.routers import blindspots as B

DDL = """
CREATE TABLE IF NOT EXISTS detection_content (
    cve_id text NOT NULL, source text NOT NULL, ref text NOT NULL, kind text NOT NULL,
    deployed boolean NOT NULL DEFAULT false, enabled boolean NOT NULL DEFAULT true, title text,
    PRIMARY KEY (cve_id, source, ref));
"""


def _db_available() -> bool:
    async def probe() -> bool:
        async with await psycopg.AsyncConnection.connect(f"{settings.postgres_dsn} connect_timeout=2") as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT 1")
        return True
    try:
        return asyncio.run(probe())
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _db_available(), reason="no Postgres available")


def _x(sql, p=None):
    return asyncio.run(db.execute(sql, p or {}))


@pytest.fixture
def world():
    schema.ensure_schema()
    _x(DDL)
    tag = uuid.uuid4().int % 90000 + 10000
    cve = {k: f"CVE-2099-{tag}{i}" for i, k in enumerate(
        ["deployed", "available", "probe", "blind", "disabled", "unlikely", "kev", "closed"])}
    host = f"host-test-blind-{tag}"
    findings = [  # (cve, forecast pct, kev, triage)
        (cve["deployed"], 0.999, False, None), (cve["available"], 0.995, False, None),
        (cve["probe"], 0.992, False, None), (cve["blind"], 0.991, False, None),
        (cve["disabled"], 0.998, False, None), (cve["unlikely"], 0.40, False, None),
        (cve["kev"], None, True, None), (cve["closed"], 0.999, False, "resolved")]
    # Where the enrichment service made the tables, a finding needs its asset.
    _x("DO $$ BEGIN IF to_regclass('public.assets') IS NOT NULL THEN "
       f"INSERT INTO assets (host_id) VALUES ('{host}'); END IF; END $$", {})
    for c, pct, kev, tri in findings:
        _x("INSERT INTO findings (asset_id, domain, cve_id, title, severity, exploit_pred_pct, kev, triage_status) "
           "VALUES (%(h)s, 'system', %(c)s, 'test', 'high', %(p)s, %(k)s, %(t)s)", {"h": host, "c": c, "p": pct, "k": kev, "t": tri})
    content = [  # (cve, source, kind, deployed, enabled)
        (cve["deployed"], "suricata:local.rules", "network", True, True),
        (cve["deployed"], "nuclei", "scanner", False, True),
        (cve["available"], "et-open", "network", False, True),
        (cve["probe"], "nuclei", "scanner", False, True),
        (cve["disabled"], "suricata:emerging-exploit.rules", "network", True, False),   # shipped commented out
        (cve["kev"], "sigmahq", "host-log", False, True)]
    for c, src, kind, dep, en in content:
        _x("INSERT INTO detection_content (cve_id, source, ref, kind, deployed, enabled) "
           "VALUES (%(c)s, %(s)s, 'r1', %(k)s, %(d)s, %(e)s)", {"c": c, "s": src, "k": kind, "d": dep, "e": en})
    yield cve
    _x("DELETE FROM detection_content WHERE cve_id LIKE %(p)s", {"p": f"CVE-2099-{tag}%"})
    _x("DELETE FROM findings WHERE asset_id = %(h)s", {"h": host})
    _x("DO $$ BEGIN IF to_regclass('public.assets') IS NOT NULL THEN "
       f"DELETE FROM assets WHERE host_id = '{host}'; END IF; END $$", {})


def _ours(out, cve):
    mine = set(cve.values())
    return {r["cve_id"]: r for r in out["cves"] if r["cve_id"] in mine}


def test_coverage_classes(world):
    rows = _ours(asyncio.run(B.blindspots(top_pct=0.99, limit=1000)), world)
    assert rows[world["deployed"]]["coverage"] == "deployed"
    assert rows[world["available"]]["coverage"] == "available", "upstream ET rule, not deployed: deploy it"
    assert rows[world["probe"]]["coverage"] == "probe-only", "a Nuclei probe is not a detection"
    assert rows[world["blind"]]["coverage"] == "blind"
    d = rows[world["disabled"]]
    assert d["coverage"] == "blind" and d["disabled_rules"] == 1, "a commented-out rule never fires"
    assert rows[world["kev"]]["likely"] and rows[world["kev"]]["coverage"] == "available"
    assert not rows[world["unlikely"]]["likely"]
    assert world["closed"] not in rows, "a resolved finding is not exposure"


def test_likely_cves_come_first_and_the_d2_queue_is_probe_only(world):
    out = asyncio.run(B.blindspots(top_pct=0.99, limit=1000))
    flags = [r["likely"] for r in out["cves"]]
    assert flags == sorted(flags, reverse=True), "every likely CVE is listed before the others"
    queue = {r["cve_id"] for r in asyncio.run(B.d2_queue(top_pct=0.99))}
    assert world["probe"] in queue and not ({world["blind"], world["available"], world["deployed"]} & queue)


def test_headline_arithmetic():
    rows = [{"likely": True, "coverage": "deployed"}, {"likely": True, "coverage": "blind"},
            {"likely": True, "coverage": "probe-only"}, {"likely": False, "coverage": "blind"}]
    s = B.summarise(rows, 0.99)
    assert s["likely"] == 3 and s["likely_without_deployed_rule"] == 2 and s["d2_queue"] == 1
    assert s["headline"].startswith("Of the 3 CVEs") and "2 have no rule referencing them" in s["headline"]
    assert s["all_by_coverage"]["blind"] == 2
