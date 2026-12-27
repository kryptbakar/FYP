"""Threat news from the site's own feeds.

The page once showed six headlines somebody had typed in, with invented dates, and a "current threat
level" worked out from them. Every item here is a row of a feed (CISA KEV, exploit lists, EPSS, MISP),
and says how many machines of this site it concerns. There is no overall level: nobody measured one.
"""
from __future__ import annotations

from fastapi import APIRouter, Query

from .. import db
from ..ask.intents import OPEN
from .freshness import AS_OF

router = APIRouter(tags=["intel"])

HERE = f"""LEFT JOIN LATERAL (SELECT count(DISTINCT f.asset_id) AS hosts, count(*) AS findings, (array_agg(DISTINCT f.asset_id))[1:5] AS names
             FROM findings f WHERE f.cve_id = x.cve_id AND {OPEN}) h ON true"""


async def _kev(n: int) -> list[dict]:
    rows = await db.fetch(f"""SELECT x.cve_id, x.vendor, x.product, x.name, x.date_added AS at, x.due_date, x.known_ransomware, h.*
            FROM kev x {HERE} ORDER BY x.date_added DESC NULLS LAST, x.cve_id LIMIT %(n)s""", {"n": n})
    return [r | {"kind": "kev", "source": "CISA KEV", "severity": "critical" if r["hosts"] else "high",
                 "title": f"Used in real attacks: {r['name'] or r['cve_id']}",
                 "text": f"CISA put {r['cve_id']} ({' '.join(filter(None, (r['vendor'], r['product'])))}) on its list of flaws that attackers use."
                         + (" Ransomware groups use it." if (r["known_ransomware"] or "").lower() == "known" else "")
                         + (f" US agencies had to fix it by {r['due_date']}." if r["due_date"] else "")} for r in rows]


async def _exploits(n: int) -> list[dict]:
    rows = await db.fetch(f"""SELECT * FROM (SELECT DISTINCT ON (x.cve_id) x.cve_id, x.source, x.ref, x.title, x.published AS at, COALESCE(x.msf, x.source = 'metasploit') AS msf, h.*
              FROM exploit_refs x {HERE} ORDER BY x.cve_id, (x.source = 'metasploit') DESC, x.published DESC NULLS LAST) y
             WHERE y.at IS NOT NULL OR y.hosts > 0 ORDER BY y.hosts > 0 DESC, y.at DESC NULLS LAST LIMIT %(n)s""", {"n": n})
    return [r | {"kind": "exploit", "source": r["source"], "severity": "high" if r["hosts"] else "medium",
                 "title": f"Public attack code for {r['cve_id']}: {r['title'] or r['ref']}",
                 "text": ("It is part of Metasploit, so no special knowledge is needed to use it. " if r["msf"] else "Anybody can download it. ") + f"Reference: {r['ref']}."}
            for r in rows]


async def _risen(n: int) -> list[dict]:
    rows = await db.fetch(f"""SELECT x.cve_id, x.epss, x.epss_prev, x.score_date AS at, h.* FROM epss x {HERE}
            WHERE x.epss - x.epss_prev >= 0.1 ORDER BY h.hosts > 0 DESC, x.epss - x.epss_prev DESC LIMIT %(n)s""", {"n": n})
    return [r | {"kind": "forecast", "source": "EPSS", "severity": "high" if r["hosts"] else "medium",
                 "title": f"{r['cve_id']} became much more likely to be used",
                 "text": f"The forecast for the next 30 days rose from {float(r['epss_prev']):.0%} to {float(r['epss']):.0%}."} for r in rows]


async def _shared(n: int) -> list[dict]:
    rows = await db.fetch("""SELECT m.event_info, count(*) AS n, max(m.seen_at) AS at, max(m.threat_level) AS threat_level,
                   count(DISTINCT s.asset_id) AS hosts, count(s.id) AS findings, (array_agg(DISTINCT s.asset_id) FILTER (WHERE s.asset_id IS NOT NULL))[1:5] AS names
              FROM misp_indicators m LEFT JOIN ioc_sightings s ON s.indicator = m.value WHERE COALESCE(m.event_info, '') <> ''
             GROUP BY 1 ORDER BY 5 DESC, 3 DESC LIMIT %(n)s""", {"n": n})
    return [r | {"kind": "shared", "source": "MISP", "severity": "critical" if r["hosts"] else "medium", "cve_id": None, "title": r["event_info"],
                 "text": f"{r['n']} address(es), domain(s) or file(s) to look out for. VYREX compares them with everything the machines report."} for r in rows]


@router.get("/intel/news", summary="What is new in the site's own feeds, and which machines here it concerns")
async def news(limit: int = Query(40, ge=1, le=200)) -> dict:
    items = [i for part in (await _kev(limit), await _exploits(limit), await _risen(limit), await _shared(limit)) for i in part]
    day = lambda i: str(i["at"] or "")[:10]  # noqa: E731
    items.sort(key=lambda i: (i["hosts"] > 0, day(i)), reverse=True)
    feeds = await db.fetch(f"SELECT feed, mode, {AS_OF} AS synced_at FROM feed_sync_log l WHERE feed IN ('kev', 'exploit', 'epss') ORDER BY feed")
    return {"items": [{"kind": i["kind"], "title": i["title"], "text": i["text"], "severity": i["severity"], "date": day(i) or None, "source": i["source"],
                       "cve_id": i.get("cve_id"), "hosts": i["hosts"], "findings": i["findings"], "names": i["names"] or []} for i in items[:limit]],
            "here": sum(i["hosts"] > 0 for i in items), "looked_at": len(items),
            "sample_only": bool(feeds) and all(f["mode"] == "seed" for f in feeds), "feeds": feeds}
