"""Which addresses, domains and file hashes to watch for, and who says so.

1. MISP, when MISP_URL and MISP_API_KEY are set: its published attributes, fetched every
   MISP_REFRESH_SEC and kept in `misp_indicators`, so matching goes on when MISP is down.
2. The site's own watch list (console, table `watchlist`).
3. What an analyst marked as an indicator in a case (`case_observables.is_ioc`), until 90 days after
   the case was last touched.
4. Without MISP, the small list bundled for demonstrations (fixtures/ioc.json).

Earlier only (4) existed, although the documents spoke of a live MISP connection.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import time
from pathlib import Path

import httpx

log = logging.getLogger("intel.indicators")
FIX = Path(__file__).parent / "fixtures" / "ioc.json"
MISP_TYPES = {"ip-dst": "ip", "ip-src": "ip", "domain": "domain", "hostname": "domain", "sha256": "hash"}
_LEVEL = {"1": "high", "2": "medium", "3": "low", "4": "low"}      # MISP threat_level_id (4 = undefined)
_DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
_HASH = re.compile(r"^[0-9a-f]{64}$")
_next_fetch = 0.0

DDL = """CREATE TABLE IF NOT EXISTS misp_indicators (
    value text PRIMARY KEY, type text NOT NULL, threat_level text, event_info text, tags jsonb NOT NULL DEFAULT '[]',
    seen_at timestamptz NOT NULL DEFAULT now())"""


def canonical(kind: str, value) -> str | None:
    """The spelling telemetry uses, or None for something that would match by accident."""
    v = str(value or "").strip().lower().rstrip(".")
    if kind == "ip":
        try:
            ip = ipaddress.ip_address(v)
        except ValueError:
            return None
        return None if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local else str(ip)
    if kind == "domain":
        return v if _DOMAIN.match(v) else None
    return v if kind == "hash" and _HASH.match(v) else None


def fetch_misp(url: str, key: str, client: httpx.Client | None = None) -> list[dict]:
    """Published attributes meant for detection (to_ids), page by page."""
    own = client is None
    client = client or httpx.Client(timeout=30, verify=os.getenv("MISP_CA") or True)
    out, page = [], 1
    try:
        while page <= 200:
            r = client.post(url.rstrip("/") + "/attributes/restSearch", headers={"Authorization": key, "Accept": "application/json"},
                            json={"returnFormat": "json", "type": sorted(MISP_TYPES), "to_ids": True, "published": True, "deleted": False,
                                  "enforceWarninglist": True, "includeEventTags": True, "last": os.getenv("MISP_LAST") or "180d", "limit": 5000, "page": page})
            r.raise_for_status()
            got = (r.json().get("response") or {}).get("Attribute") or []
            for a in got:
                kind = MISP_TYPES.get(a.get("type"))
                value = canonical(kind, a.get("value")) if kind else None
                if value:
                    ev = a.get("Event") or {}
                    out.append({"value": value, "type": a["type"], "threat_level": _LEVEL.get(str(ev.get("threat_level_id")), "medium"),
                                "event_info": ev.get("info") or a.get("comment") or "MISP attribute", "tags": [t["name"] for t in a.get("Tag") or [] if t.get("name")]})
            if len(got) < 5000:
                break
            page += 1
    finally:
        if own:
            client.close()
    return out


def refresh(pg, now: float | None = None) -> None:
    """Fetch from MISP when it is time. A MISP that does not answer keeps the last list."""
    global _next_fetch
    url, key = os.getenv("MISP_URL") or "", os.getenv("MISP_API_KEY") or ""
    now = time.monotonic() if now is None else now
    if not url or not key or now < _next_fetch:
        return
    _next_fetch = now + max(60, int(os.getenv("MISP_REFRESH_SEC") or 600))
    try:
        rows = fetch_misp(url, key)
    except (httpx.HTTPError, ValueError) as e:
        log.error("MISP did not answer (%s): matching goes on with the last list", str(e)[:200])
        return
    with pg.transaction(), pg.cursor() as cur:
        cur.execute(DDL)
        cur.execute("CREATE TEMP TABLE fresh (LIKE misp_indicators) ON COMMIT DROP")
        cur.executemany("INSERT INTO fresh (value, type, threat_level, event_info, tags, seen_at) VALUES (%s, %s, %s, %s, %s, now())",
                        list({r["value"]: (r["value"], r["type"], r["threat_level"], r["event_info"][:300], json.dumps(r["tags"])) for r in rows}.values()))
        # What MISP withdrew is no longer an indicator.
        cur.execute("DELETE FROM misp_indicators m WHERE NOT EXISTS (SELECT 1 FROM fresh f WHERE f.value = m.value)")
        cur.execute("INSERT INTO misp_indicators SELECT * FROM fresh ON CONFLICT (value) DO UPDATE SET type = EXCLUDED.type, "
                    "threat_level = EXCLUDED.threat_level, event_info = EXCLUDED.event_info, tags = EXCLUDED.tags, seen_at = now()")
    log.info("MISP: %d indicators", len(rows))


def load(pg) -> dict[str, dict]:
    """{value: {type, threat_level, event_info, tags, source}}. The site's own word comes last, so it wins."""
    refresh(pg)
    live = bool(os.getenv("MISP_URL") and os.getenv("MISP_API_KEY"))
    out = {} if live else {i["value"]: {**i, "source": "bundled list"} for i in json.loads(FIX.read_text())}
    with pg.cursor() as cur:
        cur.execute("SELECT to_regclass('misp_indicators') AS m, to_regclass('watchlist') AS w, to_regclass('case_observables') AS c")
        have = cur.fetchone()
        if live and have["m"]:
            cur.execute("SELECT value, type, threat_level, event_info, tags FROM misp_indicators")
            out.update({r["value"]: {**r, "source": "MISP"} for r in cur.fetchall()})
        if have["c"]:
            cur.execute("""SELECT o.type, o.value, o.incident_id, o.note FROM case_observables o JOIN incidents i ON i.id = o.incident_id
                            WHERE o.is_ioc AND o.type IN ('ip', 'domain', 'hash')
                              AND (i.status IN ('open', 'in_progress') OR i.updated_at > now() - interval '90 days')""")
            for r in cur.fetchall():
                if (v := canonical(r["type"], r["value"])) and v not in out:
                    out[v] = {"value": v, "type": r["type"], "threat_level": "high", "tags": [], "source": "case",
                              "event_info": f"marked as an indicator in case #{r['incident_id']}" + (f": {r['note']}" if r["note"] else "")}
        if have["w"]:
            cur.execute("SELECT type, value, severity, reason, added_by FROM watchlist WHERE enabled AND (expires_at IS NULL OR expires_at > now())")
            for r in cur.fetchall():
                if v := canonical(r["type"], r["value"]):
                    out[v] = {"value": v, "type": r["type"], "threat_level": r["severity"], "tags": [], "source": "watch list",
                              "event_info": r["reason"] or f"on this site's watch list ({r['added_by'] or 'added by hand'})"}
    return out
