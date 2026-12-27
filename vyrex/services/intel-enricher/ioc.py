"""Indicator matching: the addresses, domains and hashes in recent telemetry against the ones to
watch for (indicators.py: MISP, this site's watch list, cases).

A match becomes a finding (source_tool=misp, or watchlist for the site's own) with the context in
`threat_intel`, and a sighting.
"""
from __future__ import annotations

import logging

import db
import indicators
import sensor_alerts

log = logging.getLogger("intel.ioc")
_SEV = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}
_NAMES = ("query", "server_name", "host", "hostname")      # Zeek dns, ssl, http; Suricata


def candidates(row: dict) -> set[str]:
    """Every address, domain and hash this event names. A domain also counts for its parents:
    login.evil.example is a visit to evil.example."""
    p, k = row.get("payload") or {}, row["kind"]
    out: set[str] = set()
    if k == "network_flow":
        out.add(p.get("remote_ip"))
    elif k == "ids_alert":
        out |= {p.get("dest_ip"), p.get("src_ip")}
    elif k == "traffic_metadata":
        out |= {p.get("id.resp_h"), p.get("id.orig_h")}
        for f in _NAMES:
            parts = str(p.get(f) or "").lower().rstrip(".").split(".")
            out |= {".".join(parts[i:]) for i in range(len(parts) - 1)}
    elif k == "runtime_alert":
        out.add((p.get("fields") or {}).get("fd.sip"))
    elif k == "audit_event":
        out.add(p.get("remote_ip"))
    out.add(str(p.get("sha256") or "").lower())
    return {str(c) for c in out if c}


def _observable(row: dict, ind: str) -> tuple[str | None, int | None]:
    """The (remote_ip, remote_port) this indicator was seen on, when it IS the peer.

    Only meaningful when the matched indicator is the remote endpoint of a flow — a
    domain from a DNS query has no port, and we return (None, None) rather than invent
    one. A wrong observable is worse than no observable: it would cluster two unrelated
    findings and manufacture corroboration that does not exist.
    """
    p = row.get("payload") or {}
    if row.get("kind") == "network_flow" and p.get("remote_ip") == ind:
        port = p.get("remote_port")
        return ind, int(port) if port is not None else None
    if row.get("kind") == "ids_alert" and p.get("dest_ip") == ind:
        port = p.get("dest_port")
        return ind, int(port) if port is not None else None
    return None, None


_known: set[str] | None = None       # what the last pass watched for


def run(pg, ts, window: str = "30 days", hosts: dict[str, str] | None = None) -> int:
    """Match recent events. An indicator that is new since the last pass is also looked for in the
    last 30 days: "has anyone here ever talked to this address?" is the first thing asked about it."""
    global _known
    iocs = indicators.load(pg)
    rows = db.network_rows(ts, window, hashes=any(i["type"] in ("hash", "sha256") for i in iocs.values()))
    new = set() if _known is None or window == "30 days" else iocs.keys() - _known
    if new:
        have = {(r["host_id"], r["kind"], r["ingested_at"]) for r in rows}
        rows += [r for r in db.rows_naming(ts, sorted(new)) if (r["host_id"], r["kind"], r["ingested_at"]) not in have]
        rows.sort(key=lambda r: r["ingested_at"], reverse=True)
    created = _store(pg, iocs, rows, hosts or {})
    _known = set(iocs)
    log.info("indicators: %d watched, %d match(es) in %d event(s)%s", len(iocs), created, len(rows),
             f"; {len(new)} new one(s) looked for in the last 30 days" if new else "")
    return created


def _asset(row: dict, ind: str, hosts: dict[str, str]) -> str:
    """The host this is about. A network sensor reports for others, so there it is the host whose
    address stands on the other side of the indicator."""
    p = row.get("payload") or {}
    if row["kind"] in ("ids_alert", "traffic_metadata"):
        found = sensor_alerts.whose(hosts, *(a for a in (p.get("src_ip"), p.get("dest_ip"), p.get("id.orig_h"), p.get("id.resp_h")) if a != ind))
        if found:
            return found[0]
    return row["host_id"]


def _store(pg, iocs: dict[str, dict], rows: list[dict], hosts: dict[str, str]) -> int:
    # Rows come newest first, so the last one seen for a key is the earliest sighting.
    groups: dict[tuple, dict] = {}
    for row in rows:
        for ind in candidates(row) & iocs.keys():
            obs_ip, obs_port = _observable(row, ind)
            # One finding per host, indicator and port: the same bad address on two ports is two
            # flows, and one row for both could not cluster with the other tools' findings.
            g = groups.setdefault((_asset(row, ind, hosts), ind, obs_port), {"last": row, "ip": obs_ip, "n": 0})
            g["first"], g["n"] = row, g["n"] + 1
    for (asset, ind, port), g in groups.items():
        ioc, last, first = iocs[ind], g["last"], g["first"]
        ours = ioc["source"] in ("watch list", "case")
        db.ensure_asset(pg, asset)
        db.upsert_finding(pg, {
            "asset_id": asset, "domain": "network" if ioc["type"] not in ("hash", "sha256") else "endpoint", "rule_id": f"ioc.{ind}",
            "title": f"{'Watch list' if ours else 'IOC'} match: {ind} ({ioc.get('type')}) — {ioc.get('event_info')}",
            "description": f"{ind} was seen in {last['kind']} telemetry. Source: {ioc['source']}"
                           + (f", MISP event '{ioc.get('event_info')}'." if not ours else f", {ioc.get('event_info')}."),
            "severity": _SEV.get((ioc.get("threat_level") or "high").lower(), "HIGH"),
            "source_tool": "watchlist" if ours else "misp", "raw_ref": ind, "dedup_key": db.fp(asset, "ioc", ind),
            # What was OBSERVED, so this clusters with the agent rule and the Sigma detection about
            # the same connection instead of standing alone.
            "observable_key": db.observable_key(asset, g["ip"], port), "port": port,
            "fingerprint": db.fp("misp", asset, "network", f"ioc.{ind}", port),
            "threat_intel": {"indicator": ind, "type": ioc.get("type"), "misp_event": ioc.get("event_info"), "tags": ioc.get("tags"),
                             "list": ioc["source"], "observed_in": last["kind"]},
            "evidence": {"indicator": ind, "observed_in": last["kind"], "remote_ip": g["ip"], "remote_port": port, "agent_id": last["agent_id"],
                         "events": g["n"], "first_event_at": first["collected_at"].isoformat(), "last_event_at": last["collected_at"].isoformat(),
                         "first_ingested_at": first["ingested_at"].isoformat()}})
        _sighting(pg, ind, ioc, asset, last["collected_at"])
    return len(groups)


def _sighting(pg, ind: str, ioc: dict, asset: str, at) -> None:
    """Where and when an indicator was seen: at most one entry per host and hour."""
    with pg.cursor() as cur:
        cur.execute("SELECT to_regclass('ioc_sightings') AS t")
        if not cur.fetchone()["t"]:
            return
        cur.execute("""INSERT INTO ioc_sightings (indicator, type, finding_id, asset_id, source, seen_at)
            SELECT %(i)s, %(t)s, (SELECT id FROM findings WHERE asset_id = %(a)s AND rule_id = 'ioc.' || %(i)s ORDER BY id DESC LIMIT 1), %(a)s, %(s)s, %(at)s
             WHERE NOT EXISTS (SELECT 1 FROM ioc_sightings WHERE indicator = %(i)s AND asset_id = %(a)s
                                  AND seen_at BETWEEN %(at)s - interval '1 hour' AND %(at)s + interval '1 hour')""",
            {"i": ind, "t": ioc.get("type"), "a": asset, "s": ioc["source"], "at": at})
