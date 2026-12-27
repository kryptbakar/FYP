"""Global search + entity pages.

A SOC platform lives or dies on "type anything, find everything, pivot to the entity." This
router gives the console a single search across findings / assets / CVEs / IOCs, and entity
endpoints that aggregate everything known about a CVE or an IP so an analyst can pivot from a
chip to a full context page.
"""
from __future__ import annotations

import asyncio
import re
import urllib.error
from typing import Annotated

from fastapi import APIRouter, Query

from .. import cve_facts, db
from ..attention import CLOSED
from ..cve_names import NAMES, SHOWN

router = APIRouter(tags=["search"])


async def _part(sql: str, p: dict) -> dict:
    """{"rows": the first ones, "total": how many there are}. Each query counts with count(*) OVER () AS total."""
    rows = await db.fetch(sql, p)
    total = int(rows[0]["total"]) if rows else 0
    return {"rows": [{k: v for k, v in r.items() if k != "total"} for r in rows], "total": total}


async def _events(q: str) -> int | None:
    """How many events of the last 30 days contain these words; None when the event store does not answer."""
    from .insights import _os_search
    words = '"' + q.replace("\\", "\\\\").replace('"', '\\"') + '"'
    try:
        r = await asyncio.to_thread(_os_search, words, None, 43200, 0)
        return int(r["hits"]["total"]["value"])
    except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError, TimeoutError):
        return None


@router.get("/search", summary="Search findings, machines, cases, CVEs, indicators and events")
async def search(q: Annotated[str, Query(min_length=1, max_length=300)],
                 limit: Annotated[int, Query(ge=1, le=200)] = 15) -> dict:
    """`totals` has the real numbers; the lists carry the first `limit` of each."""
    q = q.strip()
    named = NAMES.get(q.lower())
    p = {"q": "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%", "l": limit, "named": named, "x": q.lower(),
         "id": int(q.lstrip("#")) if re.fullmatch(r"#?\d{1,9}", q) else None}
    parts = {
        "findings": """SELECT id, asset_id, title, severity, cve_id, source_tool, risk_score, kev, attack, COALESCE(triage_status, 'open') AS triage_status,
                 count(*) OVER () AS total FROM findings
            WHERE title ILIKE %(q)s OR cve_id ILIKE %(q)s OR asset_id ILIKE %(q)s OR attack ILIKE %(q)s OR rule_id ILIKE %(q)s OR cve_id = %(named)s OR id = %(id)s
            ORDER BY risk_score DESC NULLS LAST, id LIMIT %(l)s""",
        "assets": """SELECT host_id, hostname, os, ip, criticality, count(*) OVER () AS total FROM assets
            WHERE host_id ILIKE %(q)s OR hostname ILIKE %(q)s OR ip ILIKE %(q)s OR os ILIKE %(q)s OR owner_team ILIKE %(q)s OR business_service ILIKE %(q)s
            ORDER BY host_id LIMIT %(l)s""",
        "cases": """SELECT i.id, i.title, i.severity, i.status, i.created_at, count(*) OVER () AS total FROM incidents i
            WHERE i.title ILIKE %(q)s OR i.description ILIKE %(q)s OR i.id = %(id)s
               OR EXISTS (SELECT 1 FROM case_observables o WHERE o.incident_id = i.id AND o.value ILIKE %(q)s)
            ORDER BY i.created_at DESC LIMIT %(l)s""",
        "cves": """SELECT c.cve_id, max(c.score) AS cvss_score, bool_or(c.kev) AS kev, max(c.cwe) AS cwe, sum(c.n)::int AS occurrences, count(*) OVER () AS total FROM (
                SELECT cve_id, cvss_score AS score, kev, cwe, 1 AS n FROM findings WHERE cve_id ILIKE %(q)s OR cve_id = %(named)s) c
            GROUP BY c.cve_id ORDER BY cvss_score DESC NULLS LAST, c.cve_id LIMIT %(l)s""",
        "iocs": """SELECT indicator, min(type) AS type, count(*) AS sightings, count(*) OVER () AS total FROM ioc_sightings WHERE indicator ILIKE %(q)s
            GROUP BY indicator ORDER BY 3 DESC, 1 LIMIT %(l)s""",
        "watched": """SELECT value AS indicator, type, 'watch list' AS source, count(*) OVER () AS total FROM watchlist WHERE value ILIKE %(q)s ORDER BY 1 LIMIT %(l)s""",
        "threats": """SELECT value AS indicator, type, 'threat feed' AS source, count(*) OVER () AS total FROM misp_indicators WHERE value = %(x)s LIMIT %(l)s""",
    }
    names = list(parts)
    got = dict(zip(names, await asyncio.gather(*(_part(parts[n], p) for n in names))))
    # A CVE no machine here has is still in the catalogue. Only for a whole number: a part of one would match thousands.
    whole = named or (q.upper() if re.fullmatch(r"CVE-\d{4}-\d{4,}", q, re.I) else None)
    if whole and not any(c["cve_id"] == whole for c in got["cves"]["rows"]):
        c = await db.fetch_one("SELECT n.cve_id, n.cvss_score, n.cwe, EXISTS (SELECT 1 FROM kev k WHERE k.cve_id = n.cve_id) AS kev FROM nvd_cve n WHERE n.cve_id = %(c)s", {"c": whole})
        if c:
            got["cves"]["rows"].insert(0, {**c, "occurrences": 0})
            got["cves"]["total"] += 1
    seen = {r["indicator"] for r in got["iocs"]["rows"]}
    for more in ("watched", "threats"):
        extra = [r for r in got[more]["rows"] if r["indicator"] not in seen]
        seen |= {r["indicator"] for r in extra}
        got["iocs"]["rows"] += extra
        got["iocs"]["total"] += got[more]["total"] - (len(got[more]["rows"]) - len(extra))
        del got[more]
    events = await _events(q)
    totals = {k: v["total"] for k, v in got.items()}
    return {"query": q, **{k: v["rows"][:limit] for k, v in got.items()}, "totals": totals, "events": events, "total": sum(totals.values())}


@router.get("/entity/cve/{cve_id}", summary="Everything known about a CVE")
async def entity_cve(cve_id: str) -> dict:
    """`known` is false when no list on this server mentions the number. Then there is nothing to tell,
    and the console says so instead of describing a vulnerability that may not exist."""
    cve_id = cve_id.strip().upper()
    c = {"c": cve_id}
    meta = await db.fetch_one(
        "SELECT cve_id, cvss_score, cvss_severity, cvss_vector, cwe, description, published, last_modified "
        "FROM nvd_cve WHERE cve_id = %(c)s", c)
    kev = await db.fetch_one("SELECT cve_id, vendor, product, name, date_added, due_date, known_ransomware FROM kev WHERE cve_id = %(c)s", c)
    epss = await db.fetch_one("SELECT epss, percentile, score_date, epss_prev FROM epss WHERE cve_id = %(c)s", c)
    exploits = await db.fetch("SELECT source, ref, type, title FROM exploit_refs WHERE cve_id = %(c)s ORDER BY published DESC NULLS LAST", c)
    findings = await db.fetch(
        "SELECT id, asset_id, title, severity, source_tool, risk_score, COALESCE(triage_status,'open') AS triage_status "
        "FROM findings WHERE cve_id = %(c)s ORDER BY risk_score DESC NULLS LAST", c)
    affected = await db.fetch("""SELECT vendor, product, version_start, version_end, version_end_excl FROM nvd_affected WHERE cve_id = %(c)s
        ORDER BY vendor, product, version_start NULLS FIRST LIMIT 2000""", c)
    fixes = await db.fetch("""SELECT distro, release, package, status, fixed_version, note FROM distro_fixes WHERE cve_id = %(c)s
        ORDER BY distro, release, package LIMIT 200""", c)
    rules = await db.fetch("""SELECT kind, source, count(*) AS n, count(*) FILTER (WHERE deployed) AS deployed, min(ref) AS example
        FROM detection_content WHERE cve_id = %(c)s GROUP BY 1, 2 ORDER BY 1, 2""", c)
    poc = await db.fetch_one("SELECT count(*) AS n, min(created) AS first FROM poc_refs WHERE cve_id = %(c)s", c)
    catalogue = await db.fetch_one("SELECT count(*) AS n FROM nvd_cve")
    meta = meta or {}
    products = cve_facts.versions(affected)
    return {"cve_id": cve_id, "name": SHOWN.get(cve_id), "meta": meta, "kev": kev, "epss": epss,
            "known": bool(meta or kev or epss or exploits or findings or fixes), "catalogue": int(catalogue["n"]) if catalogue else 0,
            "weakness": cve_facts.weakness(meta.get("cwe")), "how": cve_facts.vector(meta.get("cvss_vector")),
            "products": products[:25], "products_total": len(products), "fixes": fixes, "rules": rules,
            "proofs": {"n": int(poc["n"]), "first": poc["first"]} if poc and poc["n"] else None,
            "exploits": exploits, "findings": findings,
            "affected_assets": sorted({f["asset_id"] for f in findings if f["triage_status"] not in CLOSED})}


@router.get("/weaknesses", summary="Name and one sentence for every CWE number")
async def weaknesses() -> dict:
    return cve_facts.CWE


@router.get("/entity/ip/{ip}", summary="Everything known about an IP / indicator")
async def entity_ip(ip: str) -> dict:
    sightings = await db.fetch(
        "SELECT id, type, finding_id, asset_id, source, seen_at FROM ioc_sightings "
        "WHERE indicator = %(i)s ORDER BY seen_at DESC",
        {"i": ip},
    )
    findings = await db.fetch(
        "SELECT id, asset_id, title, severity, source_tool, risk_score, attack, threat_intel "
        "FROM findings WHERE threat_intel->>'indicator' = %(i)s ORDER BY risk_score DESC NULLS LAST",
        {"i": ip},
    )
    return {"indicator": ip, "sightings": sightings, "findings": findings,
            "seen_on_assets": sorted({s["asset_id"] for s in sightings if s.get("asset_id")}
                                     | {f["asset_id"] for f in findings})}
