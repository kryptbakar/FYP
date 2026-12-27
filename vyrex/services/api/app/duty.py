"""The work that must happen without anybody pressing a button.

Every few seconds one replica of the API goes through a fixed list of jobs: raise alerts, open
cases, run the playbooks that have a trigger, send the alerts out, end what has run out (accepted
risks, hunts), bring back what came back, and keep today's point on the posture graph.

All of this existed as endpoints, and nothing called them: in an installation without somebody
clicking "refresh" and "correlate", a detected attack raised no alert and opened no case.

One job that fails does not stop the others, and the console shows which one it was.
"""
from __future__ import annotations

import asyncio
import json
import logging
from contextlib import suppress
from datetime import timedelta

from . import analyst, cases, db, delivery, playbooks, selfcheck, slack
from .attention import ATTACK_SQL, OPEN_SQL, RANK_SQL, WHEN_SQL, WHY_SQL, plain
from .config import settings

log = logging.getLogger("api.duty")
_LOCK = 0x56595245_44555459
BURST = timedelta(minutes=10)

DDL = """
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS host text;
ALTER TABLE alert_deliveries ADD COLUMN IF NOT EXISTS notification_id bigint;
ALTER TABLE alert_deliveries ADD COLUMN IF NOT EXISTS attempts int NOT NULL DEFAULT 0;
ALTER TABLE alert_deliveries ADD COLUMN IF NOT EXISTS next_try_at timestamptz;
ALTER TABLE alert_deliveries ADD COLUMN IF NOT EXISTS delivered_at timestamptz;
CREATE UNIQUE INDEX IF NOT EXISTS alert_deliveries_once ON alert_deliveries (notification_id, channel_id) WHERE notification_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS alert_deliveries_due ON alert_deliveries (next_try_at) WHERE next_try_at IS NOT NULL;
-- An alert older than this does not start the playbook: switching one on must not replay the past.
ALTER TABLE playbooks ADD COLUMN IF NOT EXISTS since timestamptz NOT NULL DEFAULT now();
ALTER TABLE hunts ADD COLUMN IF NOT EXISTS closed_reason text;
ALTER TABLE hunt_results ADD COLUMN IF NOT EXISTS error text;
"""


# ------------------------------------------------------------------------------------- the jobs ---
async def alerts() -> int:
    """New alerts: what WHY_SQL calls urgent, and cases past their time to resolve.

    An attack is told again when it happens again. The same sign on the same host within BURST is one
    alert (an intruder who tries twenty commands is one intruder); after that a new finding, or the
    same one on another day, is a new alert. It used to be one alert per sign, host and day, so a
    second attack in the afternoon of a day whose first was dealt with raised nothing."""
    rows = await db.fetch(f"""
        SELECT x.*, (SELECT max(n.created_at) FROM notifications n
                      WHERE x.why = 'attack_seen' AND starts_with(n.dedup_key, 'attack:' || x.asset_id || ':' || x.rule_id || ':')) AS told
          FROM (SELECT f.id, f.first_seen, f.asset_id, f.title, f.severity, f.cve_id, f.rule_id, f.risk_score, {WHY_SQL} AS why, {WHEN_SQL} AS at,
                   count(*) OVER w AS n, row_number() OVER w2 AS nr
              FROM findings f WHERE {OPEN_SQL} AND ({WHY_SQL}) IS NOT NULL
            WINDOW w AS (PARTITION BY {WHY_SQL}, f.asset_id, COALESCE(f.cve_id, f.rule_id)),
                   w2 AS (PARTITION BY {WHY_SQL}, f.asset_id, COALESCE(f.cve_id, f.rule_id) ORDER BY f.first_seen DESC, {RANK_SQL} DESC, f.id)) x
         WHERE nr = 1 OR why = 'critical_finding' ORDER BY (why = 'attack_seen') DESC, risk_score DESC NULLS LAST, id LIMIT 200""")
    made = 0
    for f in rows:
        host, more = f["asset_id"], f" ({f['n']} findings)" if f["n"] > 1 else ""
        if f["why"] == "attack_seen":
            if f["told"] and f["first_seen"] < f["told"] + BURST and f["at"].date() <= f["told"].date():
                continue
            sev = "critical" if (f["severity"] or "").upper() == "CRITICAL" else "high"
            key, title = f"attack:{host}:{f['rule_id']}:{f['id']}:{f['at']:%Y-%m-%d}", f"Attack sign on {host}: {plain(f['title'])}"
        elif f["why"] == "known_exploited":
            sev, key = "critical", f"kev:{host}:{f['cve_id'] or f['rule_id']}"
            title = f"{host} has a hole that attackers are using: {f['cve_id'] or plain(f['title'])}"
        else:
            sev, key, title = "critical", f"crit:{f['id']}", f"Critical risk on {host}"
        made += await _note(key, f["why"], sev, title, f["title"] + more, "finding", f["id"])
    for i in await db.fetch("""SELECT id, title, severity FROM incidents WHERE sla_due < now() AND status NOT IN ('resolved', 'closed') LIMIT 100"""):
        made += await _note(f"sla:{i['id']}", "sla_breach", "high", f"Case #{i['id']} is past its time to resolve", i["title"], "incident", i["id"])
    return made


async def _note(key: str, kind: str, severity: str, title: str, body: str, ref_type: str, ref_id) -> bool:
    return await db.execute("""INSERT INTO notifications (dedup_key, kind, severity, title, body, ref_type, ref_id)
            VALUES (%(k)s, %(kind)s, %(s)s, %(t)s, %(b)s, %(rt)s, %(r)s) ON CONFLICT (dedup_key) DO NOTHING RETURNING id""",
        {"k": key, "kind": kind, "s": severity, "t": title[:200], "b": (body or "")[:1000], "rt": ref_type, "r": str(ref_id)}) is not None


async def accepted_risks() -> int:
    """"Accepted until" means until. The day after, the finding is open again and somebody is told."""
    rows = await db.fetch("""
        UPDATE findings SET triage_status = 'open', triaged_by = 'vyrex', triaged_at = now(),
               triage_note = 'accepted until ' || risk_accepted_until || ' by ' || COALESCE(triaged_by, 'someone')
                             || COALESCE(': ' || NULLIF(triage_note, ''), '') || '. That time is over, so it is open again.', risk_accepted_until = NULL
         WHERE triage_status = 'risk_accepted' AND risk_accepted_until < current_date
        RETURNING id, asset_id, title, severity""")
    for f in rows:
        sev = (f["severity"] or "medium").lower()
        await _note(f"accept-over:{f['id']}:{_today()}", "acceptance_over", sev if sev in ("high", "critical") else "medium",
                    f"An accepted risk on {f['asset_id']} has run out", f["title"], "finding", f["id"])
    return len(rows)


async def came_back() -> int:
    """An attack that was marked dealt with and then happens again is not dealt with."""
    rows = await db.fetch(f"""
        UPDATE findings f SET triage_status = 'open', triage_note = 'marked ' || f.triage_status || ' by ' || COALESCE(f.triaged_by, 'someone')
               || ', and it happened again', triaged_by = 'vyrex', triaged_at = now()
         WHERE f.triage_status IN ('mitigated', 'resolved') AND {ATTACK_SQL} AND f.triaged_at IS NOT NULL
           AND (f.evidence->>'last_event_at')::timestamptz > f.triaged_at
        RETURNING f.id, f.asset_id, f.title, f.severity""")
    for f in rows:
        sev = (f["severity"] or "medium").lower()
        await _note(f"back:{f['id']}:{_today()}", "came_back", sev if sev in ("high", "critical", "medium") else "medium",
                    f"It happened again on {f['asset_id']}: {plain(f['title'])}", f["title"], "finding", f["id"])
    return len(rows)


async def hunts() -> int:
    """A hunt over every host is finished when every agent that is up has answered; any hunt ends after a day."""
    a = await db.fetch("""UPDATE hunts h SET status = 'completed' WHERE h.status = 'collecting' AND h.target = 'all' AND h.created_at < now() - interval '1 minute'
            AND EXISTS (SELECT 1 FROM hunt_results r WHERE r.hunt_id = h.id)
            AND NOT EXISTS (SELECT 1 FROM agent_clock c LEFT JOIN agent_credentials k ON k.agent_id = c.agent_id WHERE c.seen_at > now() - interval '10 minutes'
                            AND k.revoked_at IS NULL AND NOT EXISTS (SELECT 1 FROM hunt_results r WHERE r.hunt_id = h.id AND r.agent_id = c.agent_id))
            RETURNING h.id""")
    b = await db.fetch("""UPDATE hunts SET status = CASE WHEN EXISTS (SELECT 1 FROM hunt_results r WHERE r.hunt_id = hunts.id) THEN 'completed' ELSE 'expired' END,
            closed_reason = 'not every agent answered within a day' WHERE status IN ('queued', 'collecting') AND created_at < now() - interval '24 hours' RETURNING id""")
    return len(a) + len(b)


async def snapshot() -> int:
    from .routers import analytics
    await analytics._take_snapshot()
    return 1


async def old_telemetry() -> int:
    """Once a day (app/retention.py). A run by the chart's CronJob or by hand counts as today's; a
    failed one does not, so it is tried again an hour later and the console shows why."""
    if not settings.telemetry_purge or await db.fetch_one(
            """SELECT 1 AS x FROM action_audit WHERE event = 'retention_purge' AND NOT COALESCE((record->'detail'->>'dry_run')::boolean, false)
                AND created_at > now() - interval '24 hours' LIMIT 1"""):
        return 0
    from . import retention
    s = await asyncio.to_thread(retention.run)
    if s.get("errors"):
        raise RuntimeError("; ".join(s["errors"]))
    return int(s["timescale"].get("rows") or 0) + int(s["opensearch"].get("docs") or 0)


async def _cases() -> int:
    r = await cases.build()
    return len(r["created"]) + sum(j["findings"] for j in r["joined"])


async def _send() -> int:
    return (await delivery.run())["deliveries"]


# name, what it does in words, seconds between runs (0: every round)
JOBS = (("accepted_risks", "Reopen accepted risks whose date has passed", 60, accepted_risks),
        ("came_back", "Reopen attacks that happened again", 0, came_back),
        ("alerts", "Raise alerts", 0, alerts),
        ("cases", "Open cases and add new signs to them", 0, _cases),
        ("playbooks", "Run playbooks that have a trigger", 0, playbooks.triggered),
        ("analyst", "Let the AI analyst look into new attacks", 10, analyst.run),
        ("delivery", "Send alerts to the channels", 0, _send),
        ("slack", "Keep the SOC's Slack channel up to date", 5, slack.keep_up),
        ("hunts", "Close finished hunts", 30, hunts),
        ("old_telemetry", "Delete telemetry that is older than the site keeps", 3600, old_telemetry),
        ("self_check", "Check that VYREX and its agents are all right", 20, selfcheck.run),
        ("snapshot", "Keep today's point on the posture graph", 600, snapshot))


def _today() -> str:
    from datetime import datetime, timezone
    return f"{datetime.now(timezone.utc):%Y-%m-%d}"


# ------------------------------------------------------------------------------------- the loop ---
_last: dict[str, float] = {}
_state: dict[str, dict] = {}


async def run_round(now: float | None = None, only: set[str] | None = None) -> dict[str, dict]:
    """Every job that is due, in order. Returns {job: {"did": n} or {"error": text}}."""
    clock, out = asyncio.get_running_loop().time() if now is None else now, {}
    for name, _, every, job in JOBS:
        if (only and name not in only) or (every and clock - _last.get(name, -1e9) < every):
            continue
        try:
            out[name] = {"did": int(await job())}
            _last[name] = clock
        except Exception as e:  # noqa: BLE001 - the other jobs must still run
            if "error" not in _state.get(name, {}):
                log.exception("duty: %s failed; the other jobs go on", name)
            out[name] = {"error": f"{type(e).__name__}: {e}"[:300]}
    return out


async def _beat(done: dict[str, dict]) -> None:
    from datetime import datetime, timezone
    at = datetime.now(timezone.utc).isoformat()
    for name, r in done.items():
        old = _state.get(name, {})
        _state[name] = {"at": at, **r, "last_did_at": at if r.get("did") else old.get("last_did_at"),
                        "total": old.get("total", 0) + (r.get("did") or 0)}
    await db.execute("""INSERT INTO heartbeats (name, detail) VALUES ('duty', %(d)s)
                        ON CONFLICT (name) DO UPDATE SET at = now(), detail = EXCLUDED.detail""",
                     {"d": json.dumps({"every_s": settings.duty_interval_s, "jobs": _state})})


async def run_forever() -> None:
    every, failing = settings.duty_interval_s, False
    loop = asyncio.get_running_loop()
    log.info("duty: alerts, cases, playbooks and delivery run by themselves, every %g s", every)
    ready = False
    while True:
        started = loop.time()
        try:
            if not ready:
                from . import schema
                ready = await asyncio.to_thread(schema.augment_findings)
                if not ready:          # a first start: enrichment has not made the table yet
                    await asyncio.sleep(max(0.5, every))
                    continue
            async with db.transaction() as conn:       # the lock lives as long as this transaction
                got = await db.tx_execute(conn, "SELECT pg_try_advisory_xact_lock(%(k)s) AS ok", {"k": _LOCK})
                if got and got["ok"]:
                    done = await run_round()
                    await _beat(done)
                    if did := {k: v["did"] for k, v in done.items() if v.get("did") and k != "snapshot"}:
                        log.info("duty: %s", did)
            failing = False
        except Exception:  # noqa: BLE001 - a database blip must not end the loop
            if not failing:
                log.exception("duty: this round failed; trying again")
            failing = True
        await asyncio.sleep(max(0.5, every - (loop.time() - started)))


async def status() -> dict:
    row = await db.fetch_one("SELECT at, detail, extract(epoch FROM now() - at) AS age FROM heartbeats WHERE name = 'duty'")
    d = (row or {}).get("detail") or {}
    every = d.get("every_s") or settings.duty_interval_s
    alive = bool(row) and float(row["age"]) < max(60.0, every * 4)
    jobs = [{"name": n, "does": text, "every_s": every_job or every, **(d.get("jobs") or {}).get(n, {})} for n, text, every_job, _ in JOBS]
    return {"on": settings.duty_interval_s > 0, "alive": alive, "at": (row or {}).get("at"), "every_s": every, "jobs": jobs,
            "problems": [f"{j['does']}: {j['error']}" for j in jobs if j.get("error")]
            + ([] if alive else ["The loop that raises alerts and opens cases is not running"])}


def start() -> asyncio.Task | None:
    return asyncio.create_task(run_forever(), name="duty") if settings.duty_interval_s > 0 else None


async def stop(task: asyncio.Task | None) -> None:
    if task is not None:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
