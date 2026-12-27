"""Read endpoints over the assessment output (assets, findings, summary).

These back the analyst console (Phase 7) and let us inspect Phase 3 output now.
Read-only; mutations (triage, status changes) arrive with incident management.
"""
from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .. import audit, db
from ..auth_guard import current_actor
from ..receipts import _BAND

router = APIRouter(tags=["assessment"])


@router.get("/assets", summary="List monitored assets")
async def list_assets() -> list[dict]:
    return await db.fetch(
        # Business context is part of an asset now, not an extra. internet_exposed and
        # criticality are ranks 3 and 4 in the labelling rubric's signal precedence, so a
        # consumer that cannot see them cannot reproduce a triage decision - the console's
        # estate table and the command deck both reported "0 internet-facing" while two
        # assets were in fact exposed.
        "SELECT host_id, hostname, os, ip, criticality, criticality_rationale, "
        "       owner_team, environment, business_service, data_sensitivity, "
        "       internet_exposed, first_seen, last_seen "
        "FROM assets ORDER BY last_seen DESC NULLS LAST"
    )


@router.get("/assets/{host_id}", summary="Asset detail + its findings & compliance rollup")
async def get_asset(host_id: str) -> dict:
    """The host hub: asset metadata plus a rollup of its findings (by severity) and
    compliance posture, so the console can render a single host page."""
    asset = await db.fetch_one(
        # Business context is part of an asset now, not an extra. internet_exposed and
        # criticality are ranks 3 and 4 in the labelling rubric's signal precedence, so a
        # consumer that cannot see them cannot reproduce a triage decision - the console's
        # estate table and the command deck both reported "0 internet-facing" while two
        # assets were in fact exposed.
        "SELECT host_id, hostname, os, ip, criticality, criticality_rationale, "
        "       owner_team, environment, business_service, data_sensitivity, "
        "       internet_exposed, first_seen, last_seen "
        "FROM assets WHERE host_id = %(id)s",
        {"id": host_id},
    )
    if not asset:
        return {}
    findings = await db.fetch(
        "SELECT id, domain, title, severity, cve_id, source_tool, risk_score, kev, attack "
        "FROM findings WHERE asset_id = %(id)s ORDER BY risk_score DESC NULLS LAST LIMIT 100",
        {"id": host_id},
    )
    compliance = await db.fetch(
        "SELECT rule_id, benchmark, title, status FROM compliance_results "
        "WHERE asset_id = %(id)s ORDER BY (status='fail') DESC, rule_id LIMIT 100",
        {"id": host_id},
    )
    return {"asset": asset, "findings": findings, "compliance": compliance}


Short = Annotated[str | None, Field(max_length=200)]


class AssetPatch(BaseModel):
    """Only what is sent changes. null takes a value back to "nobody has said"."""
    criticality: float | None = Field(default=None, ge=0.0, le=1.0)
    internet_exposed: bool | None = None
    owner_team: Short = None
    environment: Literal["prod", "staging", "dev", "lab"] | None = None
    business_service: Short = None
    data_sensitivity: Literal["public", "internal", "confidential", "restricted"] | None = None
    criticality_rationale: Annotated[str | None, Field(max_length=1000)] = None


@router.patch("/assets/{host_id}", summary="Say what a machine is worth and whether the internet reaches it")
async def patch_asset(host_id: str, body: AssetPatch, who: Annotated[str, Depends(current_actor)] = "anonymous") -> dict:
    """Criticality feeds the risk score (within seconds: the scoring service watches
    context_changed_at); internet_exposed is an entry point for the exposure paths and a
    reason in the fix plan. Until 2026-12-27 only criticality could be set, so on a site
    where no agent saw a public address the exposure paths had no entry point at all."""
    new = body.model_dump(exclude_unset=True)
    if not new or ("criticality" in new and new["criticality"] is None):
        raise HTTPException(422, "say what to change" if not new else "criticality is a number from 0 to 1")
    async with db.transaction() as conn:
        cur = await conn.execute(f"SELECT {', '.join(new)} FROM assets WHERE host_id = %(id)s FOR UPDATE", {"id": host_id})
        old = await cur.fetchone()
        if not old:
            raise HTTPException(404, "no such machine")
        cur = await conn.execute(
            f"UPDATE assets SET {', '.join(f'{k} = %({k})s' for k in new)}, context_changed_at = now() WHERE host_id = %(id)s "
            "RETURNING host_id, hostname, criticality, criticality_rationale, owner_team, environment, business_service, "
            "data_sensitivity, internet_exposed", new | {"id": host_id})
        row = await cur.fetchone()
        await audit.append_tx(conn, None, "asset_context", who, {
            "host": host_id, "changed": {k: [None if old[k] is None else str(old[k]), None if v is None else str(v)] for k, v in new.items()}})
    return row


@router.get("/findings", summary="List findings (filterable)")
async def list_findings(
    domain: Annotated[str | None, Query(description="application|system|network")] = None,
    severity: str | None = None,
    asset_id: str | None = None,
    cve: Annotated[str | None, Query(description="filter by CVE id")] = None,
    kev: Annotated[bool | None, Query(description="only KEV-listed findings")] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[dict]:
    clauses, params = [], {}
    if domain:
        clauses.append("domain = %(domain)s"); params["domain"] = domain
    if severity:
        clauses.append("upper(severity) = upper(%(severity)s)"); params["severity"] = severity
    if asset_id:
        clauses.append("asset_id = %(asset_id)s"); params["asset_id"] = asset_id
    if cve:
        clauses.append("cve_id = %(cve)s"); params["cve"] = cve
    if kev is not None:
        clauses.append("kev = %(kev)s"); params["kev"] = kev
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params["limit"], params["offset"] = limit, offset
    return await db.fetch(
        f"""
        SELECT id, asset_id, domain, rule_id, title, severity, cve_id, source_tool, attack, package_name,
               package_version, port, proto, cvss_score, cvss_severity, epss, epss_percentile,
               kev, kev_due_date, risk_score, ml_risk_score, risk_rank, status, first_seen, last_seen,
               COALESCE(triage_status,'open') AS triage_status,
               COALESCE(exploit_available, kev OR source_tool = 'nuclei') AS exploit_available,
               exploit_pred_pct, exploit_pred_basis, runtime_tier, patch_by, patch_by_basis
        FROM findings {where}
        ORDER BY risk_score DESC NULLS LAST, (cvss_score IS NULL), cvss_score DESC
        LIMIT %(limit)s OFFSET %(offset)s
        """,
        params,
    )


@router.get("/findings/{finding_id}", summary="Finding detail (with evidence)")
async def get_finding(finding_id: int) -> dict:
    row = await db.fetch_one(
        "SELECT * FROM findings WHERE id = %(id)s", {"id": finding_id}
    )
    return row or {}


async def open_totals() -> dict:
    """The analyst's queue, counted in the database. The console used to count the list it had
    loaded, which stops at 150 rows: a site with 600 open findings read "150 ranked"."""
    rows = await db.fetch(f"""
        SELECT asset_id, COALESCE(source_tool, 'agent') AS tool, kev, COALESCE((consensus->>'n_sources')::int, (consensus->>'n_tools')::int, 1) > 1 AS agreed,
               CASE {' '.join(f"WHEN {c} THEN '{b}'" for b, c in _BAND.items())} END AS band, count(*) AS n, max(risk_score)::float AS top
          FROM findings WHERE risk_score IS NOT NULL
           AND COALESCE(triage_status, 'open') NOT IN ('false_positive', 'risk_accepted', 'mitigated', 'resolved')
         GROUP BY 1, 2, 3, 4, 5""")
    groups = await db.fetch_one("""SELECT count(DISTINCT COALESCE(consensus->>'primary', id::text)) FILTER (WHERE risk_score IS NOT NULL) AS n,
           count(*) FILTER (WHERE risk_score IS NULL) AS unscored FROM findings WHERE COALESCE(triage_status, 'open') NOT IN ('false_positive', 'risk_accepted', 'mitigated', 'resolved')""")
    out: dict = {"clusters": (groups or {}).get("n", 0), "unscored": (groups or {}).get("unscored", 0), "n": 0, "kev": 0, "agreed": 0, "bands": dict.fromkeys(_BAND, 0), "by_tool": {}, "by_asset": {}}
    for r in rows:
        n = r["n"]
        out["n"] += n
        out["kev"] += n if r["kev"] else 0
        out["agreed"] += n if r["agreed"] else 0
        out["bands"][r["band"]] = out["bands"].get(r["band"], 0) + n
        out["by_tool"][r["tool"]] = out["by_tool"].get(r["tool"], 0) + n
        a = out["by_asset"].setdefault(r["asset_id"], {"n": 0, "top": 0.0})
        a["n"], a["top"] = a["n"] + n, max(a["top"], r["top"])
    return out


@router.get("/stats/summary", summary="Findings rollup for dashboards")
async def stats_summary() -> dict:
    by_domain = await db.fetch(
        "SELECT domain, severity, count(*) AS count FROM findings GROUP BY domain, severity ORDER BY 1,2"
    )
    kev = await db.fetch("SELECT count(*) AS count FROM findings WHERE kev")
    assets = await db.fetch("SELECT count(*) AS count FROM assets")
    top_cves = await db.fetch(
        """
        SELECT cve_id, max(cvss_score) AS cvss, max(epss) AS epss, bool_or(kev) AS kev,
               count(*) AS occurrences
        FROM findings WHERE cve_id IS NOT NULL
        GROUP BY cve_id ORDER BY cvss DESC NULLS LAST LIMIT 10
        """
    )
    return {
        "assets": (assets[0]["count"] if assets else 0),
        "kev_findings": (kev[0]["count"] if kev else 0),
        "open": await open_totals(),
        "by_domain_severity": by_domain,
        "top_cves": top_cves,
    }
