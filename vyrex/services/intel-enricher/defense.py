"""What autonomous defense needs from the detection worker (services/api/app/autodefense.py).

Three things that are not Sigma rules, because Sigma describes one event and these do not:

- password guessing, counted per source address. The audit stream reports each failed login with
  the address the login program saw; one address failing on MIN_CONNECTIONS separate
  connections within WINDOW is a finding that names that address. If the same address then gets in,
  the finding is CRITICAL and carries the session it opened;
- a fire drill's marker event, so the time the whole chain takes can be measured on a real host;
- which rules this worker really runs (sensor_rules), so a coverage view counts those and not a
  list somebody typed, and a heartbeat, so "detection is running" is a fact and not a hope.
"""
from __future__ import annotations

import json
import logging
import os
from datetime import datetime

import db
import sigma_eval
import site_rules

log = logging.getLogger("intel.defense")

WINDOW = "10 minutes"
MIN_CONNECTIONS = int(os.getenv("GUESSING_MIN_CONNECTIONS") or 8)

DDL = """
CREATE TABLE IF NOT EXISTS sensor_rules (
    file text PRIMARY KEY, title text, technique text, level text, seen_at timestamptz NOT NULL DEFAULT now());
ALTER TABLE sensor_rules ADD COLUMN IF NOT EXISTS running boolean NOT NULL DEFAULT true;
CREATE TABLE IF NOT EXISTS heartbeats (
    name text PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), detail jsonb NOT NULL DEFAULT '{}');
"""

_GUESSING = """
SELECT host_id, payload->>'remote_ip' AS ip,
       count(DISTINCT payload->>'pid') FILTER (WHERE payload->>'success' = 'false') AS connections,
       array_agg(DISTINCT payload->>'account') FILTER (WHERE payload->>'success' = 'false' AND payload ? 'account') AS accounts,
       min(collected_at) FILTER (WHERE payload->>'success' = 'false') AS first, max(collected_at) FILTER (WHERE payload->>'success' = 'false') AS last,
       min(ingested_at) AS ingested, (array_agg(agent_id ORDER BY ingested_at DESC))[1] AS agent_id,
       (array_agg(payload || jsonb_build_object('at', collected_at) ORDER BY collected_at DESC)
           FILTER (WHERE payload->>'success' = 'true' AND payload->>'type' = 'USER_LOGIN'))[1] AS got_in
  FROM telemetry_raw
 WHERE kind = 'audit_event' AND payload->>'type' IN ('USER_AUTH', 'USER_LOGIN') AND payload ? 'remote_ip'
   AND ingested_at > now() - %s::interval
 GROUP BY 1, 2
HAVING count(DISTINCT payload->>'pid') FILTER (WHERE payload->>'success' = 'false') >= %s
"""

_DRILLS = """SELECT host_id, agent_id, payload, collected_at, ingested_at FROM telemetry_raw
              WHERE kind = 'audit_event' AND payload->>'action' = 'defense_drill' AND ingested_at > now() - interval '15 minutes'"""


def guessing_finding(r: dict) -> dict:
    ip, host, got_in = r["ip"], r["host_id"], r["got_in"]
    in_after = bool(got_in) and datetime.fromisoformat(got_in["at"]) >= r["first"]
    accounts = [a for a in (r["accounts"] or []) if a]
    ev = {"remote_ip": ip, "connections": r["connections"], "accounts": accounts[:20], "window": WINDOW, "agent_id": r["agent_id"],
          "first_event_at": r["first"].isoformat(), "last_event_at": r["last"].isoformat(),
          "first_ingested_at": r["ingested"].isoformat(), "got_in": in_after}
    if in_after:
        ev["last_event_at"] = max(r["last"], datetime.fromisoformat(got_in["at"])).isoformat()
        ev["actor"] = {k: got_in[k] for k in ("session", "login_user", "pid", "exe") if k in got_in} | {"login_ip": ip}
    return {
        "asset_id": host, "domain": "network", "rule_id": "auth.password_guessing",
        "title": f"Password guessing from {ip}" + (" - and it got in" if in_after else ""),
        "description": f"{r['connections']} separate connections from {ip} failed to log in within {WINDOW}, trying "
                       f"{len(accounts)} account(s)." + (" The same address then logged in." if in_after else ""),
        "severity": "CRITICAL" if in_after else "HIGH", "source_tool": "agent", "raw_ref": ip, "attack": "T1110",
        "dedup_key": db.fp(host, "auth", ip), "fingerprint": db.fp("agent", host, "network", "auth.password_guessing", ip), "evidence": ev}


def drill_finding(r: dict) -> dict:
    p, host = r["payload"], r["host_id"]
    return {"asset_id": host, "domain": "network", "rule_id": "vyrex.drill", "title": f"Fire drill #{p.get('drill_id')} (not an attack)",
            "description": "A marker event sent by VYREX itself, to time the chain from event to action.", "severity": "INFO",
            "source_tool": "agent", "raw_ref": str(p.get("drill_id")), "dedup_key": db.fp(host, "drill", p.get("drill_id")),
            "fingerprint": db.fp("agent", host, "network", "vyrex.drill", p.get("drill_id")),
            "evidence": {"drill_id": p.get("drill_id"), "remote_ip": p.get("remote_ip"), "agent_id": r["agent_id"],
                         "first_event_at": r["collected_at"].isoformat(), "last_event_at": r["collected_at"].isoformat(),
                         "first_ingested_at": r["ingested_at"].isoformat()}}


def run(pg, ts) -> int:
    with ts.cursor() as cur:
        cur.execute(_GUESSING, (WINDOW, MIN_CONNECTIONS))
        found = [guessing_finding(r) for r in cur.fetchall()]
        cur.execute(_DRILLS)
        drills = [drill_finding(r) for r in cur.fetchall()]
    for f in found + drills:
        db.ensure_asset(pg, f["asset_id"])
        db.upsert_finding(pg, f)
    if drills:                       # never in anyone's queue, and never counted as an attack
        with pg.cursor() as cur:
            cur.execute("ALTER TABLE findings ADD COLUMN IF NOT EXISTS triage_status text DEFAULT 'open'")
            cur.execute("UPDATE findings SET triage_status = 'resolved' WHERE rule_id = 'vyrex.drill' AND triage_status = 'open'")
    if found:
        log.info("password guessing: %d source address(es)", len(found))
    return len(found)


_published = None


def publish_rules(pg) -> None:
    """The rules this worker runs, for the coverage view. Written when they change."""
    global _published
    base, _ = sigma_eval.load_rules()
    rules = site_rules.effective(pg, base, sigma_eval.RULES_DIR)
    if _published is rules:
        return
    running, off = {r["file"]: r for r in rules}, [r for r in base if r["file"] in site_rules.switched_off()]
    with pg.transaction(), pg.cursor() as cur:
        cur.execute("DELETE FROM sensor_rules")
        cur.executemany("INSERT INTO sensor_rules (file, title, technique, level, running) VALUES (%s, %s, %s, %s, %s)", [
            (r["file"], r["meta"].get("title"), sigma_eval._technique(r["meta"].get("tags", [])), str(r["meta"].get("level") or "medium"),
             r["file"] in running) for r in [*rules, *off]]
            + [("defense.py: password guessing", "Password guessing from one address", "T1110", "high", True)])
    _published = rules


def beat(pg, detail: dict) -> None:
    with pg.cursor() as cur:
        cur.execute("INSERT INTO heartbeats (name, detail) VALUES ('detection', %s) "
                    "ON CONFLICT (name) DO UPDATE SET at = now(), detail = EXCLUDED.detail", (json.dumps(detail),))
