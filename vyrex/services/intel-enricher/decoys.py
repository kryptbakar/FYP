"""D6 decoys: keep the honeytokens table true to what the agents report.

An agent sends `decoy_armed` while a decoy file is in place and `decoy_touched` when a program
opened, changed or removed it. The finding itself comes from the Sigma rule
(rules/vyrex/linux/decoy_touched.yml), like every other detection. This module only records
which decoys are really there and which were touched, so the console never shows one that is
not. No action is started: containment stays behind the two-person approval.
"""
from __future__ import annotations

import logging
from datetime import timedelta

import db

log = logging.getLogger("intel-enricher")

SAME_TOUCH = timedelta(minutes=10)      # twice the agent's default DECOY_INTERVAL_SEC

_EVENTS = """SELECT host_id, payload, ingested_at FROM telemetry_raw
              WHERE kind = 'audit_event' AND payload->>'action' IN ('decoy_armed', 'decoy_touched')
                AND ingested_at > now() - %s::interval ORDER BY ingested_at"""


def summarise(rows: list[dict]) -> dict[tuple[str, str], dict]:
    """The latest word on each decoy, from events in time order."""
    out: dict[tuple[str, str], dict] = {}
    for r in rows:
        p = r["payload"]
        d = out.setdefault((r["host_id"], p["path"]), {"kind": p.get("decoy_kind"), "confirmed": None, "reads": None,
                                                       "touched": None, "by": None})
        if p["action"] == "decoy_armed":
            d["confirmed"], d["reads"] = r["ingested_at"], bool(p.get("reads_watched"))
        else:
            # One change is reported twice: by the kernel, which names the program, and by the
            # agent's own periodic check, which cannot. The second report must not hide the name.
            same = d["touched"] is not None and r["ingested_at"] - d["touched"] < SAME_TOUCH
            who = f" as {p['user']}" if p.get("user") else ""
            if p.get("exe"):
                d["by"] = p["exe"] + who
            elif not (d["by"] and same):
                d["by"] = f"file {p.get('change') or 'touched'}, program not seen"
            d["touched"] = r["ingested_at"]
    return out


def run(pg, ts, window: str = "1 day") -> int:
    with pg.cursor() as cur:
        cur.execute("SELECT to_regclass('public.honeytokens') IS NOT NULL AS ok")
        if not cur.fetchone()["ok"]:
            return 0                                    # the API creates the table at its first start
    with ts.cursor() as cur:
        cur.execute(_EVENTS, (window,))
        found = summarise(cur.fetchall())
    with pg.cursor() as cur:
        for (host, path), d in found.items():
            cur.execute(
                """INSERT INTO honeytokens (name, kind, location, host_id, path, confirmed_at, reads_watched, state, tripped_at, tripped_by)
                   VALUES (%(loc)s, %(kind)s, %(loc)s, %(h)s, %(p)s, %(c)s, %(r)s,
                           CASE WHEN %(t)s::timestamptz IS NULL THEN 'armed' ELSE 'tripped' END, %(t)s, %(by)s)
                   ON CONFLICT (name) DO UPDATE SET
                     host_id = EXCLUDED.host_id, path = EXCLUDED.path,
                     confirmed_at = GREATEST(honeytokens.confirmed_at, EXCLUDED.confirmed_at),
                     reads_watched = COALESCE(EXCLUDED.reads_watched, honeytokens.reads_watched),
                     state = CASE WHEN EXCLUDED.tripped_at > COALESCE(honeytokens.rearmed_at, '-infinity')
                                  THEN 'tripped' ELSE honeytokens.state END,
                     tripped_at = CASE WHEN EXCLUDED.tripped_at > COALESCE(honeytokens.rearmed_at, '-infinity')
                                       THEN EXCLUDED.tripped_at ELSE honeytokens.tripped_at END,
                     tripped_by = CASE WHEN EXCLUDED.tripped_at > COALESCE(honeytokens.rearmed_at, '-infinity')
                                       THEN EXCLUDED.tripped_by ELSE honeytokens.tripped_by END""",
                {"loc": f"{host}:{path}", "kind": "decoy file: " + (d["kind"] or "unknown"), "h": host, "p": path,
                 "c": d["confirmed"], "r": d["reads"], "t": d["touched"], "by": d["by"]})
    pg.commit()
    touched = sum(d["touched"] is not None for d in found.values())
    log.info("decoys: %d reported, %d touched", len(found), touched)
    return touched
