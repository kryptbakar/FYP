"""Threat intelligence — attribution + a knowledge graph (OpenCTI pattern) and sightings (MISP).

OpenCTI's value is the *graph*: an indicator links to malware, which links to a threat actor
and the ATT&CK techniques they use. The same chain is assembled here for one finding, from the tags
its indicator carries (MISP galaxies) and its CVE. Where they name nobody, nobody is named.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .. import db
from ..auth_guard import current_actor
from ..cve_names import SHOWN as CVE_NAMES

router = APIRouter(tags=["intel"])

_GALAXY = re.compile(r'^misp-galaxy:(?P<kind>[a-z0-9-]+)="(?P<name>[^"]+)"$')
_MALWARE = {"malpedia", "mitre-malware", "mitre-tool", "tool", "ransomware", "rat", "botnet", "banker", "stealer"}
_ACTOR = {"threat-actor", "mitre-intrusion-set", "microsoft-activity-group"}


def _attribute(finding: dict) -> dict:
    """Who and what, only where the indicator's own tags or the CVE say it.

    This used to guess malware from the ATT&CK technique, so every hole in a public service was
    "Log4Shell" and every web connection "Cobalt Strike", used by an actor nobody had named. A
    technique is shared by hundreds of tools: it says how, never who."""
    ti = finding.get("threat_intel") if isinstance(finding.get("threat_intel"), dict) else {}
    malware = actor = campaign = basis = None
    for tag in ti.get("tags") or []:
        t = str(tag)
        g = _GALAXY.match(t)
        if g and g["kind"] in _MALWARE or t.startswith("malware:"):
            malware = malware or (g["name"].split(" - ")[0] if g else t.split(":", 1)[1])
        elif g and g["kind"] in _ACTOR or t.startswith("actor:"):
            actor = actor or (g["name"].split(" - ")[0] if g else t.split(":", 1)[1])
        elif t.startswith("campaign:"):
            campaign = campaign or t.split(":", 1)[1]
    if malware in ("generic", "unknown"):
        malware = None
    if malware or actor or campaign:
        basis = f"tags of the indicator ({ti.get('list') or 'threat feed'})"
    elif finding.get("cve_id") in CVE_NAMES:
        malware, basis = CVE_NAMES[finding["cve_id"]], "the CVE"
    return {"indicator": ti.get("indicator"), "malware": malware, "actor": actor, "campaign": campaign, "basis": basis,
            "technique": finding.get("attack"), "confidence": ti.get("confidence")}


@router.get("/findings/{finding_id}/intel-graph", summary="Knowledge graph for a finding (entities + relations)")
async def intel_graph(finding_id: int) -> dict:
    f = await db.fetch_one(
        "SELECT id, asset_id, title, cve_id, attack, threat_intel FROM findings WHERE id=%(id)s",
        {"id": finding_id},
    )
    if not f:
        return {"nodes": [], "edges": []}
    a = _attribute(f)
    nodes, edges = [], []

    def node(nid, label, typ):
        if not any(n["id"] == nid for n in nodes):
            nodes.append({"id": nid, "label": label, "type": typ})

    node(f"asset:{f['asset_id']}", f["asset_id"], "asset")
    node(f"finding:{f['id']}", f"finding #{f['id']}", "finding")
    edges.append({"from": f"finding:{f['id']}", "to": f"asset:{f['asset_id']}", "label": "affects"})
    if f.get("cve_id"):
        node(f"cve:{f['cve_id']}", f["cve_id"], "cve")
        edges.append({"from": f"finding:{f['id']}", "to": f"cve:{f['cve_id']}", "label": "is"})
    if a["technique"]:
        node(f"ttp:{a['technique']}", a["technique"], "technique")
        edges.append({"from": f"finding:{f['id']}", "to": f"ttp:{a['technique']}", "label": "maps to"})
    if a["indicator"]:
        node(f"ioc:{a['indicator']}", a["indicator"], "indicator")
        edges.append({"from": f"finding:{f['id']}", "to": f"ioc:{a['indicator']}", "label": "observed"})
    if a["malware"]:
        node(f"mal:{a['malware']}", a["malware"], "malware")
        src = f"ioc:{a['indicator']}" if a["indicator"] else f"ttp:{a['technique']}" if a["technique"] else f"finding:{f['id']}"
        edges.append({"from": src, "to": f"mal:{a['malware']}", "label": "indicates"})
    if a["actor"]:
        node(f"actor:{a['actor']}", a["actor"], "actor")
        if a["malware"]:
            edges.append({"from": f"mal:{a['malware']}", "to": f"actor:{a['actor']}", "label": "used by"})
    if a["campaign"]:
        node(f"camp:{a['campaign']}", a["campaign"], "campaign")
        if a["actor"]:
            edges.append({"from": f"actor:{a['actor']}", "to": f"camp:{a['campaign']}", "label": "part of"})
    return {"attribution": a, "nodes": nodes, "edges": edges}


@router.get("/intel/attribution", summary="Attribution rollup across active findings")
async def attribution_rollup(limit: Annotated[int, Query(ge=1, le=500)] = 200) -> dict:
    rows = await db.fetch(
        "SELECT id, attack, cve_id, threat_intel FROM findings WHERE threat_intel IS NOT NULL "
        "OR cve_id = ANY(%(c)s) ORDER BY risk_score DESC NULLS LAST LIMIT %(l)s", {"l": limit, "c": list(CVE_NAMES)})
    actors: dict[str, int] = {}
    malware: dict[str, int] = {}
    for r in rows:
        a = _attribute(r)
        if a["actor"]:
            actors[a["actor"]] = actors.get(a["actor"], 0) + 1
        if a["malware"]:
            malware[a["malware"]] = malware.get(a["malware"], 0) + 1
    return {"actors": [{"name": k, "findings": v} for k, v in sorted(actors.items(), key=lambda x: -x[1])],
            "malware": [{"name": k, "findings": v} for k, v in sorted(malware.items(), key=lambda x: -x[1])]}


# --------------------------------------------------------------- sightings ----
class SightingIn(BaseModel):
    indicator: str
    type: str | None = None
    finding_id: int | None = None
    asset_id: str | None = None
    source: str | None = None


@router.get("/intel/sightings", summary="Recent IOC sightings")
async def sightings(limit: Annotated[int, Query(ge=1, le=200)] = 50) -> list[dict]:
    return await db.fetch(
        "SELECT id, indicator, type, finding_id, asset_id, source, seen_at "
        "FROM ioc_sightings ORDER BY seen_at DESC LIMIT %(l)s", {"l": limit})


@router.post("/intel/sightings", summary="Record an IOC sighting")
async def add_sighting(s: SightingIn) -> dict:
    return await db.execute(
        "INSERT INTO ioc_sightings (indicator, type, finding_id, asset_id, source) "
        "VALUES (%(i)s,%(t)s,%(f)s,%(a)s,%(s)s) RETURNING id, indicator, seen_at",
        {"i": s.indicator, "t": s.type, "f": s.finding_id, "a": s.asset_id, "s": s.source or "analyst"},
    ) or {}


# --------------------------------------------------------------- watch list ----
_DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")


FILES = {"exe", "dll", "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ps1", "bat", "cmd", "js", "vbs", "txt", "iso", "lnk", "rar", "7z", "elf", "jar"}   # none is a top-level domain


class WatchIn(BaseModel):
    value: str = Field(max_length=300)
    severity: str = "high"
    reason: str | None = Field(None, max_length=300)
    expires_at: datetime | None = None


def _kind(value: str) -> tuple[str, str]:
    """(type, usual spelling) of an address, domain or SHA-256, or 400."""
    v = value.strip().lower().replace("[.]", ".").rstrip(".")
    v = re.sub(r"^h(tt|xx)ps?://", "", v).split("/")[0]
    try:
        ip = ipaddress.ip_address(v)
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
            raise HTTPException(400, f"{ip} is not the address of another machine")
        return "ip", str(ip)
    except ValueError:
        pass
    if re.fullmatch(r"[0-9a-f]{64}", v):
        return "hash", v
    if v.rsplit(".", 1)[-1] in FILES:
        raise HTTPException(400, "that is a file name, which anybody can choose; its SHA-256 hash is what identifies a file")
    if _DOMAIN.match(v):
        return "domain", v
    raise HTTPException(400, "not an address, a domain or a SHA-256 hash")


@router.get("/intel/watchlist", summary="What this site watches for, beside the threat feed")
async def watchlist() -> list[dict]:
    return await db.fetch("""SELECT w.*, (w.enabled AND (w.expires_at IS NULL OR w.expires_at > now())) AS active,
            (SELECT count(*) FROM ioc_sightings s WHERE s.indicator = w.value) AS sightings,
            (SELECT max(seen_at) FROM ioc_sightings s WHERE s.indicator = w.value) AS last_seen,
            (SELECT count(DISTINCT asset_id) FROM ioc_sightings s WHERE s.indicator = w.value) AS hosts FROM watchlist w ORDER BY w.added_at DESC""")


@router.post("/intel/watchlist", summary="Watch for an address, a domain or a file hash (also in the last 30 days)")
async def add_watch(w: WatchIn, who: Annotated[str, Depends(current_actor)] = "anonymous") -> dict:
    kind, value = _kind(w.value)
    if w.severity.lower() not in ("low", "medium", "high", "critical"):
        raise HTTPException(400, "severity is low, medium, high or critical")
    if w.expires_at and (w.expires_at if w.expires_at.tzinfo else w.expires_at.replace(tzinfo=timezone.utc)) <= datetime.now(timezone.utc):
        raise HTTPException(400, "expires_at is in the past")
    return await db.execute("""INSERT INTO watchlist (value, type, severity, reason, expires_at, added_by) VALUES (%(v)s, %(t)s, %(s)s, %(r)s, %(e)s, %(w)s)
            ON CONFLICT (value) DO UPDATE SET severity = EXCLUDED.severity, reason = EXCLUDED.reason, expires_at = EXCLUDED.expires_at, enabled = true,
                added_by = EXCLUDED.added_by, added_at = now() RETURNING *""",
        {"v": value, "t": kind, "s": w.severity.lower(), "r": w.reason, "e": w.expires_at, "w": who or "analyst"}) or {}


@router.delete("/intel/watchlist/{value}", summary="Stop watching for something (what was found stays)")
async def remove_watch(value: str) -> dict:
    row = await db.execute("DELETE FROM watchlist WHERE value = %(v)s RETURNING value", {"v": value.strip().lower()})
    if not row:
        raise HTTPException(404, "not on the watch list")
    return {**row, "removed": True}
