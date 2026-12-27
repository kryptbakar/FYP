"""Alerts of the network and runtime sensors become findings on the host they are about.

Suricata and Falco already decided that something is wrong. Their alerts were stored and could be
searched, but nobody was told: an alert became a finding only when its address was on the threat
list as well.

A network sensor stands beside the hosts, so its own name says nothing about who was attacked. The
host is looked up by address, from what the agents report about their own connections. Only when
no address belongs to a known host does the finding stay with the sensor.
"""
from __future__ import annotations

import logging
import re

import db

log = logging.getLogger("intel.sensors")

SURICATA = {1: "HIGH", 2: "MEDIUM", 3: "LOW"}        # Suricata's own priority; 4 and up are informational
FALCO = {"emergency": "CRITICAL", "alert": "CRITICAL", "critical": "CRITICAL", "error": "HIGH", "warning": "MEDIUM", "notice": "LOW"}
PER_RULE = 20                                        # more different peers than this share one finding
_TECHNIQUE = re.compile(r"\bT\d{4}(?:[._]\d{3})?\b", re.I)

_IDS = """
SELECT host_id, payload->>'signature_id' AS sid, payload->>'signature' AS signature, payload->>'category' AS category, payload->>'severity' AS severity,
       payload->>'src_ip' AS src_ip, payload->>'dest_ip' AS dest_ip, min(payload->>'dest_port') AS dest_port, count(DISTINCT payload->>'dest_port') AS ports,
       bool_and(COALESCE(payload->>'action', '') = 'blocked') AS blocked, max(payload->>'techniques') AS techniques,
       count(*) AS n, min(collected_at) AS first, max(collected_at) AS last, min(ingested_at) AS ingested
  FROM telemetry_raw WHERE kind = 'ids_alert' AND payload ? 'signature' AND ingested_at > now() - %s::interval
 GROUP BY 1, 2, 3, 4, 5, 6, 7 ORDER BY max(collected_at) DESC LIMIT 5000"""

_RUNTIME = """
SELECT host_id, payload->>'hostname' AS hostname, payload->>'rule' AS rule, payload->>'priority' AS priority,
       COALESCE(payload->'fields'->>'proc.cmdline', payload->'fields'->>'fd.name', payload->'fields'->>'proc.name', '') AS subject,
       max(payload->'fields'->>'container.name') AS container, max(payload->'fields'->>'user.name') AS account, max(payload->>'output') AS output,
       max(payload->>'techniques') AS techniques, count(*) AS n, min(collected_at) AS first, max(collected_at) AS last, min(ingested_at) AS ingested
  FROM telemetry_raw WHERE kind = 'runtime_alert' AND payload ? 'rule' AND ingested_at > now() - %s::interval
 GROUP BY 1, 2, 3, 4, 5 ORDER BY max(collected_at) DESC LIMIT 5000"""


def whose(hosts: dict[str, str], *addresses: str | None) -> tuple[str, str] | None:
    """(host, its address) of the first address that belongs to a known host."""
    for a in addresses:
        if a and a in hosts:
            return hosts[a], a
    return None


def technique(text: str | None) -> str | None:
    m = _TECHNIQUE.search(text or "")
    return m.group(0).upper().replace("_", ".") if m else None


def _times(r: dict) -> dict:
    return {"events": r["n"], "first_event_at": r["first"].isoformat(), "last_event_at": r["last"].isoformat(), "first_ingested_at": r["ingested"].isoformat()}


def ids_finding(r: dict, hosts: dict[str, str], peer: str | None = None) -> dict:
    """The host an alert is about is the one it was sent to, else the one that sent it."""
    found = whose(hosts, r["dest_ip"], r["src_ip"])
    host = found[0] if found else r["host_id"]
    other = r["src_ip"] if found and found[1] == r["dest_ip"] else r["dest_ip"]
    outward = bool(found) and found[1] == r["src_ip"]
    level = int(r["severity"]) if str(r["severity"] or "").isdigit() else 3
    port = int(r["dest_port"]) if r["ports"] == 1 and str(r["dest_port"] or "").isdigit() else None
    subject = peer or other
    also = hosts.get(other)
    return {
        "asset_id": host, "domain": "network", "rule_id": f"ids.{r['sid']}",
        "title": f"Suricata: {r['signature']} ({'to' if outward else 'from'} {subject})"[:300],
        "description": f"The network sensor saw this between {r['src_ip']} and {r['dest_ip']}. Category: {r['category'] or 'none'}."
                       + (" The sensor blocked it." if r["blocked"] else "") + ("" if found else " Neither address belongs to a host with an agent."),
        "severity": SURICATA.get(level, "INFO"), "source_tool": "suricata", "raw_ref": str(r["sid"]),
        "dedup_key": db.fp(host, "ids", r["sid"]), "port": port,
        # The same recipe as every other producer, so three tools that saw one connection agree.
        "observable_key": db.observable_key(host, other, port) if outward and peer is None else None,
        "fingerprint": db.fp("suricata", host, r["sid"], subject), "attack": technique(r["techniques"]), "threat_intel": None,
        "evidence": {"signature": r["signature"], "signature_id": r["sid"], "category": r["category"], "src_ip": r["src_ip"], "dest_ip": r["dest_ip"],
                     "remote_ip": other, "remote_port": port, "other_host": also, "blocked": r["blocked"], "sensor": r["host_id"], **_times(r)}}


def runtime_finding(r: dict, names: dict[str, str]) -> dict:
    host = names.get((r["hostname"] or "").lower()) or r["host_id"]
    subject = r["subject"] or r["container"] or "(no subject)"
    return {
        "asset_id": host, "domain": "endpoint", "rule_id": "falco." + re.sub(r"[^a-z0-9]+", "-", (r["rule"] or "").lower()).strip("-")[:80],
        "title": f"Falco: {r['rule']} [{subject[:80]}]", "description": (r["output"] or "")[:1000],
        "severity": FALCO.get((r["priority"] or "").lower(), "INFO"), "source_tool": "falco", "raw_ref": r["rule"],
        "dedup_key": db.fp(host, "falco", r["rule"]), "observable_key": None, "port": None,
        "fingerprint": db.fp("falco", host, r["rule"], subject), "attack": technique(r["techniques"]), "threat_intel": None,
        "evidence": {"rule": r["rule"], "priority": r["priority"], "subject": subject[:2000], "container": r["container"], "sensor": r["host_id"],
                     "actor": {"user": r["account"]} if r["account"] else {}, **_times(r)}}


def run(pg, ts, window: str = "30 days", hosts: dict[str, str] | None = None) -> int:
    with ts.cursor() as cur:
        ids = cur.execute(_IDS, (window,)).fetchall()
        runtime = cur.execute(_RUNTIME, (window,)).fetchall()
    out: dict[str, dict] = {}
    if ids:
        hosts = db.hosts_by_address(ts) if hosts is None else hosts
        peers: dict[tuple, set] = {}
        for r in ids:
            f = ids_finding(r, hosts)
            seen = peers.setdefault((f["asset_id"], r["sid"]), set())
            ip = f["evidence"]["remote_ip"]
            if ip not in seen and len(seen) >= PER_RULE:       # one source sweeping a network is one finding, not a thousand
                f = ids_finding(r, hosts, peer="further addresses")
            seen.add(ip)
            old = out.get(f["fingerprint"])
            if old:        # rows come newest first
                old["evidence"]["events"] += r["n"]
                old["evidence"]["first_event_at"] = min(old["evidence"]["first_event_at"], f["evidence"]["first_event_at"])
            else:
                out[f["fingerprint"]] = f
    if runtime:
        with pg.cursor() as cur:
            names = {}
            for a in cur.execute("SELECT host_id, hostname FROM assets").fetchall():
                names.update({(a["hostname"] or "").lower(): a["host_id"], a["host_id"].lower(): a["host_id"]})
            names.pop("", None)
        for r in runtime:
            f = runtime_finding(r, names)
            out.setdefault(f["fingerprint"], f)
    for f in out.values():
        db.ensure_asset(pg, f["asset_id"])
        db.upsert_finding(pg, f)
    if out:
        log.info("sensors: %d finding(s) from %d Suricata and %d Falco group(s)", len(out), len(ids), len(runtime))
    return len(out)


def keep_addresses(pg, hosts: dict[str, str]) -> None:
    """Write each host's address on its asset, where the inventory shows it: the one used last,
    an IPv4 one if there is any. `hosts` comes oldest use first (db.hosts_by_address)."""
    by_host: dict[str, str] = {}
    for ip, h in hosts.items():
        if ":" not in ip or ":" in by_host.get(h, ":"):
            by_host[h] = ip
    with pg.cursor() as cur:
        cur.execute("SELECT 1 AS x FROM information_schema.columns WHERE table_name = 'assets' AND column_name = 'ip'")
        if cur.fetchone():
            for h, ip in by_host.items():
                cur.execute("UPDATE assets SET ip = %s WHERE host_id = %s AND ip IS DISTINCT FROM %s", (ip, h, ip))
