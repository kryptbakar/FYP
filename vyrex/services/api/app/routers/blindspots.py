"""Predicted-but-blind (innovation D3): the CVEs on our hosts most likely to be exploited next,
joined with the detection content that references them.

For every open CVE finding the view answers: if this is exploited here, would a sensor we
actually run fire a rule that references it?

  deployed   an ENABLED rule in a folder our sensors load (feed-sync scans
             tools/suricata/rules and the intel-enricher's Sigma rules: detection_content
             rows with deployed = true). The console's detection-rules catalogue is not
             counted: no sensor evaluates it.
  available  no deployed rule, but ET Open or SigmaHQ ship an enabled one: deploy it.
  probe-only no rule anywhere, but a Nuclei template probes for the flaw: the D2 compiler's
             queue (turn the probe into a verified Suricata rule).
  blind      nothing references the CVE.

Honest limit, shown with the numbers: a rule that names no CVE may still catch the attack, so
the claim is "no rule referencing this CVE", never "undetectable".
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query

from .. import db
from .freshness import AS_OF

router = APIRouter(tags=["blindspots"])

OPEN = ("COALESCE(f.triage_status,'open') NOT IN "
        "('false_positive','risk_accepted','mitigated','resolved')")

STATUS_SQL = """
    CASE WHEN COALESCE(d.deployed_rules, 0) > 0 THEN 'deployed'
         WHEN COALESCE(d.upstream_rules, 0) > 0 THEN 'available'
         WHEN COALESCE(d.probes, 0) > 0 THEN 'probe-only'
         ELSE 'blind' END
"""


def _query(top_pct: float, limit: int | None) -> tuple[str, dict]:
    sql = f"""
    WITH host_cves AS (
        SELECT f.cve_id,
               count(DISTINCT f.asset_id)                       AS hosts,
               (array_agg(DISTINCT f.asset_id))[1:5]            AS sample_hosts,
               max(f.exploit_pred_pct)::float                   AS forecast_pct,
               bool_or(COALESCE(f.kev, false))                  AS kev,
               max(f.epss)::float                               AS epss,
               max(f.cvss_score)::float                         AS cvss
        FROM findings f
        WHERE f.cve_id IS NOT NULL AND {OPEN}
        GROUP BY f.cve_id
    ), det AS (
        SELECT cve_id,
               count(*) FILTER (WHERE deployed AND enabled AND kind <> 'scanner')     AS deployed_rules,
               count(*) FILTER (WHERE NOT deployed AND enabled AND kind <> 'scanner') AS upstream_rules,
               count(*) FILTER (WHERE kind = 'scanner')                               AS probes,
               count(*) FILTER (WHERE NOT enabled AND kind <> 'scanner')              AS disabled_rules,
               (array_agg(source || ' ' || ref ORDER BY deployed DESC, kind = 'scanner', source, ref)
                    FILTER (WHERE enabled))[1:6]                                       AS refs
        FROM detection_content
        WHERE cve_id IN (SELECT cve_id FROM host_cves)
        GROUP BY cve_id
    ), gen AS (   -- D2: verified generated rules waiting for (or past) two-person approval
        SELECT cve_id, count(*) FILTER (WHERE status = 'offered') AS offered,
               count(*) FILTER (WHERE status = 'approved') AS approved
        FROM generated_rules GROUP BY cve_id
    )
    SELECT h.*, COALESCE(d.deployed_rules, 0) AS deployed_rules,
           COALESCE(d.upstream_rules, 0) AS upstream_rules, COALESCE(d.probes, 0) AS probes,
           COALESCE(d.disabled_rules, 0) AS disabled_rules, COALESCE(d.refs, '{{}}') AS refs,
           COALESCE(g.offered, 0) AS generated_offered, COALESCE(g.approved, 0) AS generated_approved,
           {STATUS_SQL} AS coverage,
           (h.kev OR COALESCE(h.forecast_pct, 0) >= %(top)s) AS likely
    FROM host_cves h LEFT JOIN det d USING (cve_id) LEFT JOIN gen g USING (cve_id)
    ORDER BY (h.kev OR COALESCE(h.forecast_pct, 0) >= %(top)s) DESC,
             ({STATUS_SQL}) = 'deployed', h.kev DESC, h.forecast_pct DESC NULLS LAST, h.hosts DESC, h.cve_id
    """
    if limit:
        sql += " LIMIT %(limit)s"
    return sql, {"top": top_pct, "limit": limit}


def summarise(rows: list[dict], top_pct: float) -> dict:
    """The headline: of the CVEs on our hosts most likely to be exploited next (known
    exploited, or in the forecast's top slice), how many have no deployed rule."""
    likely = [r for r in rows if r["likely"]]
    by = lambda rs, c: sum(1 for r in rs if r["coverage"] == c)  # noqa: E731
    blind_likely = [r for r in likely if r["coverage"] != "deployed"]
    return {
        "cves_on_hosts": len(rows),
        "likely": len(likely),
        "likely_without_deployed_rule": len(blind_likely),
        "likely_by_coverage": {c: by(likely, c) for c in ("deployed", "available", "probe-only", "blind")},
        "all_by_coverage": {c: by(rows, c) for c in ("deployed", "available", "probe-only", "blind")},
        "d2_queue": len([r for r in likely if r["coverage"] == "probe-only"]),
        "likely_definition": f"in CISA KEV, or forecast percentile >= {top_pct}",
        "headline": (f"Of the {len(likely)} CVEs on our hosts most likely to be exploited next, "
                     f"{len(blind_likely)} have no rule referencing them in any deployed sensor."),
        "limit": "A rule that names no CVE may still detect the attack: this counts rules "
                 "referencing the CVE, it does not claim the attack is undetectable.",
    }


@router.get("/blindspots", summary="D3: likely-to-be-exploited CVEs on our hosts with no deployed detection")
async def blindspots(
    top_pct: Annotated[float, Query(ge=0.5, le=1.0, description="forecast percentile counted as likely")] = 0.99,
    limit: Annotated[int, Query(ge=1, le=1000)] = 50,
) -> dict:
    if not await _have_table():
        return {"available": False, "summary": None, "cves": [],
                "reason": "detection content not synced yet: run feed-sync --feeds detections"}
    sql, params = _query(top_pct, None)
    rows = await db.fetch(sql, params)
    sync = (await db.fetch_one(f"SELECT rows, mode, {AS_OF} AS synced_at FROM feed_sync_log l WHERE feed = 'detections'")
            if await _have_table("feed_sync_log") else None)
    return {"available": True, "summary": summarise(rows, top_pct), "synced": sync, "cves": rows[:limit]}


@router.get("/blindspots/d2-queue", summary="D3 -> D2: likely CVEs on our hosts with a Nuclei probe but no rule")
async def d2_queue(top_pct: Annotated[float, Query(ge=0.5, le=1.0)] = 0.99) -> list[dict]:
    if not await _have_table():
        return []
    sql, params = _query(top_pct, None)
    rows = await db.fetch(sql, params)
    return [r for r in rows if r["likely"] and r["coverage"] == "probe-only"]


async def _have_table(name: str = "detection_content") -> bool:
    row = await db.fetch_one("SELECT to_regclass(%(t)s) IS NOT NULL AS ok", {"t": f"public.{name}"})
    return bool(row and row["ok"])
