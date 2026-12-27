"""Autonomous defense: what the console and the agents ask of it. The engine itself is autodefense.py.

* The level (`/defense/policy`) says what the engine may do without asking. Lowering it, and the
  emergency stop, take one person and work at once. Raising it takes two, and lapses.
* What is in force now, why it was done and how long it took, with one button to end it early.
* A fire drill: a harmless marker goes through the whole chain on a real host, and every stage is timed.
* Standing orders and file repairs are ordinary two-person requests on the signed channel.
* Two agent routes: an action has ended, and a standing order was carried out.

Safety invariant: nothing that cannot undo itself is ever done without two people (PRDS FR-REJ-02).
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, Literal

from fastapi import Depends, APIRouter, Header, HTTPException, Query
from pydantic import BaseModel, Field

from .. import agent_auth, audit, autodefense, db, roles, signing, timed
from ..auth_guard import current_actor, current_actor_source, current_mfa, current_role
from ..config import settings
from . import response

router = APIRouter(tags=["defense"])

RANK = {"advisory": 0, "reversible": 1, "full": 2}
Who = Annotated[str, Depends(current_actor)]
Source = Annotated[str, Depends(current_actor_source)]
Role = Annotated[str | None, Depends(current_role)]
Mfa = Annotated[bool | None, Depends(current_mfa)]

# Kill-chain techniques the coverage view looks up.
KILLCHAIN = [
    ("Initial Access", "T1190"), ("Execution", "T1059"), ("Privilege Escalation", "T1068"),
    ("Defense Evasion", "T1562"), ("Credential Access", "T1003"), ("Lateral Movement", "T1021"),
    ("Command & Control", "T1071"), ("Exfiltration", "T1041"),
]


async def _person(who: str, src: str, role: str | None, mfa: bool | None) -> tuple[str, str]:
    """Who decides, proven as well as this deployment can prove it (same rules as an approval)."""
    name, how = response._decider(who, src, None)
    if how.startswith("authenticated"):
        if settings.mfa_enforced and not mfa:
            raise HTTPException(403, "this needs a session signed in with a second factor")
        if role == "approver" and (why := await roles.approver_standing(name, role, how)):
            raise HTTPException(403, why)
    return name, how


def _need_key() -> None:
    if not signing.signing_available():
        raise HTTPException(503, "command signing key unavailable: nothing can be sent to an agent")


# --------------------------------------------------------------- the level ------
class PolicyIn(BaseModel):
    level: str  # advisory | reversible | full
    hours: int = Field(168, ge=1, le=8760)


class StopIn(BaseModel):
    reason: str = Field("", max_length=300)
    lift: bool = True       # also end what is in force


@router.get("/defense/policy", summary="What the engine may do without asking, and until when")
async def get_policy() -> dict:
    return await autodefense.policy()


@router.put("/defense/policy", summary="Lower the level at once, or ask for a higher one")
async def set_policy(p: PolicyIn, who: Who = "anonymous", src: Source = "none", role: Role = None, mfa: Mfa = None) -> dict:
    if p.level not in RANK:
        raise HTTPException(400, f"level must be one of {sorted(RANK)}")
    if p.hours > settings.defense_level_max_hours:
        raise HTTPException(400, f"a level lasts at most {settings.defense_level_max_hours} hours, then two people renew it")
    name, how = await _person(who, src, role, mfa)
    now = await autodefense.policy()
    async with db.transaction() as conn:
        await db.tx_execute(conn, "UPDATE defense_level_requests SET status='cancelled', decided_by=%(w)s, decided_at=now() WHERE status='pending'", {"w": name})
        if p.level == "advisory" or (RANK[p.level] < RANK[now["level"]] and not now["stopped"]):
            await db.tx_execute(conn, """INSERT INTO defense_policy (id, level, updated_by) VALUES (1, %(l)s, %(w)s)
                    ON CONFLICT (id) DO UPDATE SET level = %(l)s, updated_by = %(w)s, updated_at = now(), stopped_at = NULL, stopped_by = NULL,
                        stop_reason = NULL, lapses_at = CASE WHEN %(l)s = 'advisory' THEN NULL ELSE defense_policy.lapses_at END""",
                                {"l": p.level, "w": name})
            await audit.append_tx(conn, None, "defense_level", name, {"from": now["level"], "to": p.level, "source": how})
        else:
            row = await db.tx_execute(conn, "INSERT INTO defense_level_requests (level, hours, requested_by) VALUES (%(l)s,%(h)s,%(w)s) RETURNING id",
                                      {"l": p.level, "h": p.hours, "w": name})
            await audit.append_tx(conn, None, "defense_level_requested", name, {"request": row["id"], "to": p.level, "hours": p.hours, "source": how})
    out = await autodefense.policy()
    if out["pending"]:
        out["note"] = "nothing has changed yet: a second person has to confirm this within an hour"
    return out


@router.post("/defense/policy/requests/{request_id}/confirm", summary="The second person agrees to a higher level")
async def confirm_level(request_id: int, who: Who = "anonymous", src: Source = "none", role: Role = None, mfa: Mfa = None) -> dict:
    name, how = await _person(who, src, role, mfa)
    async with db.transaction() as conn:
        r = await db.tx_execute(conn, """SELECT *, created_at > now() - interval '1 hour' AS fresh FROM defense_level_requests
                                          WHERE id=%(i)s FOR UPDATE""", {"i": request_id})
        if r is None:
            raise HTTPException(404, "no such request")
        if r["status"] != "pending" or not r["fresh"]:
            raise HTTPException(409, "this request is no longer open: ask again")
        if r["requested_by"] == name:
            raise HTTPException(403, "a second person has to confirm, not the one who asked")
        await db.tx_execute(conn, "UPDATE defense_level_requests SET status='confirmed', decided_by=%(w)s, decided_at=now() WHERE id=%(i)s", {"w": name, "i": request_id})
        await db.tx_execute(conn, """INSERT INTO defense_policy (id, level, updated_by, confirmed_by, lapses_at)
                VALUES (1, %(l)s, %(r)s, %(w)s, now() + make_interval(hours => %(h)s)) ON CONFLICT (id) DO UPDATE SET level = %(l)s, updated_by = %(r)s,
                    confirmed_by = %(w)s, updated_at = now(), lapses_at = now() + make_interval(hours => %(h)s),
                    stopped_at = NULL, stopped_by = NULL, stop_reason = NULL""",
                            {"l": r["level"], "r": r["requested_by"], "w": name, "h": r["hours"]})
        await audit.append_tx(conn, None, "defense_level", name, {"to": r["level"], "hours": r["hours"], "requested_by": r["requested_by"],
                                                                  "request": request_id, "source": how})
    return await autodefense.policy()


@router.post("/defense/stop", summary="Emergency stop: nothing automatic from now on, and end what is in force")
async def stop(s: StopIn, who: Who = "anonymous", src: Source = "none") -> dict:
    # No second factor and no waiting period here: stopping has to work for whoever notices first.
    name, how = response._decider(who, src, None)
    return await autodefense.emergency_stop(name, how, s.reason, s.lift)


# ------------------------------------------------------------- what it did, and is doing ----
@router.post("/defense/evaluate", summary="Look at the new findings now instead of in a moment")
async def evaluate() -> dict:
    return await autodefense.run_pass()


@router.get("/defense/in-force", summary="Everything in force on the hosts now, and when it ends")
async def in_force() -> list[dict]:
    rows = await db.fetch("""
        SELECT a.id, a.agent_id, a.action_type, a.params, a.status, a.origin, a.requested_by, a.approvals, a.completed_at, a.ends_at, a.ended_at, a.ended_how,
               d.asset_id, d.reason, d.trigger, EXISTS (SELECT 1 FROM response_actions u WHERE (u.params->>'reverses')::bigint = a.id
                                                          AND u.status IN ('pending_approval', 'approved', 'dispatched')) AS ending
          FROM response_actions a LEFT JOIN defense_decisions d ON d.action_id = a.id
         WHERE a.status = 'completed' AND a.ended_at IS NULL AND (
               a.action_type = ANY(%(t)s) AND a.ends_at > now() - interval '1 day' OR a.action_type = 'reflex_arm' AND a.ends_at > now()
            OR a.action_type = ANY(%(r)s) AND NOT EXISTS (SELECT 1 FROM response_actions u WHERE (u.params->>'reverses')::bigint = a.id
                                                            AND u.status = 'completed'))
         ORDER BY a.ends_at NULLS LAST, a.id""", {"t": list(timed.TIMED), "r": ["network_isolate", "user_disable"]})
    return [r | {"target": timed.target_of(r["action_type"], r["params"] or {}), "state": timed.state_of(r),
                 "ends_early_with": "one person" if r["action_type"] in timed.UNDO else "two people"} for r in rows]


@router.post("/defense/actions/{action_id}/undo", summary="End a block, a freeze or a standing order early (one person)")
async def undo(action_id: int, who: Who = "anonymous", src: Source = "none", role: Role = None, mfa: Mfa = None) -> dict:
    name, how = await _person(who, src, role, mfa)
    _need_key()
    try:
        return await autodefense.undo(action_id, name, how)
    except LookupError as e:
        raise HTTPException(404, str(e)) from None
    except ValueError as e:
        raise HTTPException(409, str(e)) from None


@router.get("/defense/decisions", summary="What the engine decided, why, and what became of it")
async def decisions(limit: Annotated[int, Query(ge=1, le=500)] = 40) -> list[dict]:
    rows = await db.fetch("""
        SELECT d.id, d.finding_id, d.asset_id, d.agent_id, d.title, d.verdict, d.trigger, d.action_type, d.target, d.blast, d.mode, d.executed, d.action_id,
               d.reason, d.latency_ms, d.event_at, d.created_at, a.status, a.result->>'output' AS output, a.completed_at, a.ends_at, a.ended_at, a.ended_how
          FROM defense_decisions d LEFT JOIN response_actions a ON a.id = d.action_id ORDER BY d.created_at DESC, d.id DESC LIMIT %(n)s""", {"n": limit})
    for r in rows:
        r["state"] = timed.state_of(r) if r["action_id"] else "nothing was done"
    return rows


# Only decisions about real events whose result the agent confirmed count towards a time or a total.
_REAL = "event_at IS NOT NULL AND trigger IS DISTINCT FROM 'drill'"


@router.get("/defense/stats", summary="Autonomous-defense KPIs")
async def stats() -> dict:
    agg = await db.fetch_one(f"""
        SELECT count(*) AS decisions, count(*) FILTER (WHERE executed AND mode IN ('autonomous', 'reflex')) AS auto_executed,
               count(*) FILTER (WHERE mode = 'reflex' AND executed) AS by_standing_order, count(*) FILTER (WHERE mode = 'two_person_queued') AS queued,
               count(*) FILTER (WHERE mode = 'held') AS held,
               (percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE executed AND mode IN ('autonomous', 'reflex')))::int AS median_ms
          FROM defense_decisions WHERE {_REAL}""")
    decoys = await db.fetch_one("SELECT count(*) AS total, count(*) FILTER (WHERE state='tripped') AS tripped FROM honeytokens")
    return {"sentinel": agg or {}, "decoys": decoys or {}}


@router.get("/defense/record", summary="How well it has done: times, failures, and how often people disagreed")
async def record(days: Annotated[int, Query(ge=1, le=365)] = 30) -> dict:
    p = {"d": days}
    by = await db.fetch(f"""
        SELECT d.trigger, d.mode, d.action_type, count(*) AS n, count(*) FILTER (WHERE d.executed) AS confirmed,
               count(*) FILTER (WHERE a.status IN ('failed', 'verify_failed')) AS failed, count(*) FILTER (WHERE a.ended_how = 'lifted') AS ended_by_people,
               count(*) FILTER (WHERE a.status = 'rejected') AS refused_by_people,
               (percentile_cont(0.5) WITHIN GROUP (ORDER BY d.latency_ms) FILTER (WHERE d.executed))::int AS median_ms,
               (percentile_cont(0.95) WITHIN GROUP (ORDER BY d.latency_ms) FILTER (WHERE d.executed))::int AS p95_ms, max(d.latency_ms) FILTER (WHERE d.executed) AS max_ms
          FROM defense_decisions d LEFT JOIN response_actions a ON a.id = d.action_id
         WHERE d.{_REAL.replace("trigger", "d.trigger")} AND d.created_at > now() - make_interval(days => %(d)s)
         GROUP BY 1, 2, 3 ORDER BY 1, 2, 3""", p)
    auto = [r for r in by if r["mode"] in ("autonomous", "reflex")]
    return {"days": days, "rows": by, "automatic": sum(r["confirmed"] for r in auto), "failed": sum(r["failed"] for r in auto),
            "ended_by_people": sum(r["ended_by_people"] for r in auto),
            "note": "Times run from the event on the host to the agent's confirmation, corrected for the host's measured clock error. "
                    "Drills are not counted. An action a person ended early is the nearest thing to a wrong one."}


# ----------------------------------------------------------------- is it really on? ---------
def _ago(t: datetime | None) -> float | None:
    return None if t is None else (datetime.now(timezone.utc) - t).total_seconds()


def _span(s: float) -> str:
    return f"{s:.0f} s" if s < 120 else f"{s / 60:.0f} min" if s < 7200 else f"{s / 3600:.0f} h" if s < 172800 else f"{s / 86400:.0f} days"


@router.get("/defense/health", summary="Every link of the chain, checked: would it act right now?")
async def health() -> dict:
    beats = {r["name"]: r for r in await db.fetch("SELECT name, at, detail FROM heartbeats")}
    pol = await autodefense.policy()
    checks: list[dict] = []

    def add(name: str, ok: bool | None, text: str, needed: bool = True) -> None:
        checks.append({"name": name, "ok": ok, "text": text, "needed": needed})

    e = beats.get("engine")
    late = _ago(e["at"]) if e else None
    add("The engine is running", late is not None and late < max(30, settings.defense_interval_s * 5),
        "it is switched off (DEFENSE_INTERVAL_S=0)" if settings.defense_interval_s <= 0 else "it has never run" if late is None
        else f"last looked {_span(late)} ago, looks every {settings.defense_interval_s:g} s")
    d = beats.get("detection")
    late, every = (_ago(d["at"]), int((d["detail"] or {}).get("every_s") or 0)) if d else (None, 0)
    add("Detection is running", every > 0 and late is not None and late < max(60, every * 4),
        "it has never run" if late is None else f"last pass {_span(late)} ago" + (f", every {every} s" if every else ", and it only runs when someone starts it (INTEL_LOOP_SEC)"))
    add("Commands can be signed", signing.signing_available(), "the signing key is readable" if signing.signing_available() else "the signing key is missing")
    agents = await db.fetch("""SELECT c.agent_id, c.seen_at, c.skew_s, c.flagged, c.cannot, c.seen_at > now() - interval '1 minute' AS here,
                (SELECT count(*) FROM response_actions a WHERE a.agent_id = c.agent_id AND a.action_type = 'reflex_arm' AND a.status = 'completed'
                    AND a.ended_at IS NULL AND a.ends_at > now()) AS orders
           FROM agent_clock c LEFT JOIN agent_credentials k USING (agent_id) WHERE k.revoked_at IS NULL ORDER BY c.agent_id""")
    here = [a for a in agents if a["here"]]
    add("Hosts are listening", bool(here), f"{len(here)} of {len(agents)} agent(s) asked for commands in the last minute")
    unable = {a["agent_id"]: no for a in here if (no := timed.cannot(a["cannot"]))}
    if here:
        add("Hosts can carry it out", not unable, "every host can block an address and freeze a session" if not unable else
            "; ".join(f"{a} cannot {' or '.join({'ip_block': 'block', 'session_pause': 'freeze'}.get(k, k) for k in no)}: {', '.join(no.values())}" for a, no in unable.items()),
            needed=all("ip_block" in unable.get(a["agent_id"], {}) for a in here))
    wrong = [a["agent_id"] for a in here if a["flagged"]]
    add("Clocks agree", not wrong, "all within a minute of the server" if not wrong else f"wrong clock on {', '.join(wrong)}: their agents may refuse commands", needed=bool(wrong))
    decoys = await db.fetch_one("SELECT count(*) AS n FROM honeytokens WHERE confirmed_at > now() - interval '1 hour' AND state = 'armed'") or {"n": 0}
    add("Decoys are in place", decoys["n"] > 0, f"{decoys['n']} watched by an agent", needed=False)
    orders = sum(a["orders"] for a in here)
    add("Standing orders", orders > 0, f"{orders} in force: these work even when a host is cut off from this server" if orders else "none: a host cut off from this server can do nothing by itself", needed=False)
    last = next((x for x in await drills(limit=20) if x["passed"] is not None), None)
    add("Last fire drill", None if last is None else last["passed"], "never done" if last is None else
        (f"passed on {last['agent_id']} {_span(_ago(last['started_at']))} ago: {last['event_to_action_s']:.1f} s from event to action" if last["passed"]
         else f"failed on {last['agent_id']}: {last['problem']}"), needed=False)
    works = all(c["ok"] for c in checks if c["needed"])
    return {"works": works, "acts_alone": pol["acts_alone"] if works else [], "level": pol["level"], "why_advisory": pol["why_advisory"],
            "summary": ("Autonomous defense is stopped." if pol["stopped"] else "The chain is broken: this server would do nothing." + (" Standing orders on the hosts still work." if orders else "") if not works
                        else "Working, and it only asks: every action waits for two people." if not pol["acts_alone"]
                        else "Working, and it acts alone on: " + " and ".join({"ip_block": "blocking an address", "session_pause": "freezing a login session"}[a] for a in pol["acts_alone"]) + "."),
            "checks": checks, "agents": agents}


# ------------------------------------------------------------------------- fire drill --------
class DrillIn(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)


@router.post("/defense/drill", summary="Fire drill: send a harmless marker through the whole chain on a real host")
async def drill(d: DrillIn, who: Who = "anonymous", src: Source = "none", role: Role = None, mfa: Mfa = None) -> dict:
    """The agent reports a marker event naming an address from the documentation network (192.0.2.0/24, which
    belongs to nobody). Detection has to find it, the engine has to decide, and the agent has to block that
    address for a minute: the same code, the same signature and the same firewall as a real attack."""
    name, how = await _person(who, src, role, mfa)
    _need_key()
    if (await autodefense.policy())["stopped"]:
        raise HTTPException(409, "autonomous defense is stopped: a drill would not get through")
    if not await db.fetch_one("SELECT 1 AS x FROM agent_clock WHERE agent_id=%(a)s AND seen_at > now() - interval '2 minutes'", {"a": d.agent_id}):
        raise HTTPException(409, f"{d.agent_id} has not asked for commands in the last two minutes")
    async with db.transaction() as conn:
        await db.tx_execute(conn, "SELECT pg_advisory_xact_lock(hashtext(%(a)s)) AS x", {"a": "drill:" + d.agent_id})
        used = {r["address"] for r in await db.tx_fetch(conn, "SELECT address, started_at > now() - interval '2 minutes' AS running FROM defense_drills "
                                                              "WHERE agent_id=%(a)s AND started_at > now() - interval '1 day'", {"a": d.agent_id})}
        if await db.tx_execute(conn, "SELECT 1 AS x FROM defense_drills WHERE agent_id=%(a)s AND started_at > now() - interval '90 seconds'", {"a": d.agent_id}):
            raise HTTPException(409, "a drill is already running on this host")
        address = random.choice([a for i in range(1, 255) if (a := f"192.0.2.{i}") not in used] or ["192.0.2.1"])  # noqa: S311 - not a secret
        row = await db.tx_execute(conn, "INSERT INTO defense_drills (agent_id, address, started_by) VALUES (%(a)s,%(ip)s,%(w)s) RETURNING id",
                                  {"a": d.agent_id, "ip": address, "w": name})
        aid = await response.issue_signed(conn, d.agent_id, "drill", {"drill_id": row["id"], "address": address}, name, origin="person",
                                          approval={"approver": name, "source": how, "at": datetime.now(timezone.utc).isoformat()}, why={"drill": row["id"]})
        await db.tx_execute(conn, "UPDATE defense_drills SET action_id=%(x)s WHERE id=%(i)s", {"x": aid, "i": row["id"]})
    timed.wake()
    return {"id": row["id"], "agent_id": d.agent_id, "address": address, "action_id": aid}


_STAGES = [("sent", "The agent took the command", "the agent is not asking for commands"),
           ("marked", "The host reported the marker event", "the agent did not confirm the marker"),
           ("detected", "Detection found it", "detection did not find it: is it running all the time (INTEL_LOOP_SEC), and does this agent's telemetry arrive?"),
           ("decided", "The engine decided", "the engine did not act on it"),
           ("delivered", "The agent took the order to block", "the agent did not fetch the order"),
           ("contained", "The firewall blocks the address", "the agent could not block"),
           ("ended", "The block ended by itself", "no word yet that the block has ended")]


@router.get("/defense/drills", summary="Fire drills, with the time every stage took")
async def drills(limit: Annotated[int, Query(ge=1, le=100)] = 10) -> list[dict]:
    rows = await db.fetch("""
        SELECT r.id, r.agent_id, r.address, r.started_by, r.started_at, m.status AS marker_status, m.dispatched_at AS sent, m.completed_at AS marked,
               m.result->>'output' AS marker_output, f.first_seen AS detected, d.created_at AS decided, d.mode, d.reason, d.latency_ms,
               b.status AS block_status, b.dispatched_at AS delivered, b.completed_at AS contained, b.result->>'output' AS block_output, b.ended_at AS ended
          FROM defense_drills r LEFT JOIN response_actions m ON m.id = r.action_id
          LEFT JOIN LATERAL (SELECT id, first_seen FROM findings WHERE rule_id = 'vyrex.drill' AND raw_ref = r.id::text AND evidence->>'agent_id' = r.agent_id LIMIT 1) f ON true
          LEFT JOIN LATERAL (SELECT * FROM defense_decisions WHERE finding_id = f.id AND trigger = 'drill' ORDER BY (mode = 'autonomous') DESC, id LIMIT 1) d ON true
          LEFT JOIN response_actions b ON b.id = d.action_id
         ORDER BY r.id DESC LIMIT %(n)s""", {"n": limit})
    out = []
    for r in rows:
        why = (r["marker_output"] if r["marker_status"] in ("failed", "verify_failed") else r["reason"] if r["mode"] == "held"
               else r["block_output"] if r["block_status"] in ("failed", "verify_failed") else None)
        at = {k: r[k] for k, *_ in _STAGES}
        if why:
            at["marked" if r["marker_status"] != "completed" else "contained"] = None
        stages = [{"stage": k, "text": text, "at": at[k], "after_s": (at[k] - r["started_at"]).total_seconds() if at[k] else None} for k, text, _ in _STAGES]
        missing = next((hint for k, _, hint in _STAGES[:-1] if at[k] is None), None)
        over = why is not None or _ago(r["started_at"]) > 180
        passed = True if missing is None else False if over else None
        out.append({"id": r["id"], "agent_id": r["agent_id"], "address": r["address"], "started_by": r["started_by"], "started_at": r["started_at"],
                    "stages": stages, "passed": passed, "problem": (why or missing) if passed is False else None,
                    "event_to_action_s": r["latency_ms"] / 1000 if r["latency_ms"] is not None else
                    ((at["contained"] - at["marked"]).total_seconds() if at["contained"] and at["marked"] else None)})
    return out


# ---------------------------------------------------- requests that wait for two people --------
class RequestIn(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)
    action_type: Literal["ip_block", "session_pause", "file_rollback", "rollback_undo", "baseline_accept", "reflex_arm"]
    params: dict = {}


@router.post("/defense/requests", summary="Ask for a block, a freeze, a file repair or a standing order (two people approve)")
async def ask(r: RequestIn, who: Who = "anonymous") -> dict:
    return await response.create_request(None, response.ActionIn(agent_id=r.agent_id, action_type=r.action_type, params=r.params), who)


# ------------------------------------------------------------------------ the agents' side ----
class EndedIn(BaseModel):
    ref: str = Field(max_length=200)
    how: Literal["expired", "lifted"]
    output: str = Field("", max_length=4000)
    at: datetime


class DoneIn(BaseModel):
    ref: str = Field(min_length=1, max_length=200)
    type: Literal["session_pause", "ip_block", "none"]
    params: dict[str, Any] | None = None
    ok: bool
    output: str = Field("", max_length=4000)
    at: datetime


class ReflexIn(BaseModel):
    order: int
    trigger: Literal["decoy_touched", "sensor_tamper"]
    event: dict[str, Any]
    done: list[DoneIn] = Field(min_length=1, max_length=4)
    event_at: datetime
    took_ms: int = Field(ge=0)


@router.post("/v1/agents/{agent_id}/ended", summary="Agent reports that a timed action has ended")
async def ended(agent_id: str, e: EndedIn, authorization: Annotated[str | None, Header()] = None) -> dict:
    await agent_auth.require_agent_as(authorization, agent_id)
    async with db.transaction() as conn:
        a = await db.tx_execute(conn, "SELECT id FROM response_actions WHERE agent_id=%(a)s AND (agent_ref=%(r)s OR id::text=%(r)s) AND action_type = ANY(%(t)s)",
                                {"a": agent_id, "r": e.ref, "t": list(timed.TIMED)})
        if a is None:
            raise HTTPException(404, "no such timed action on this agent")
        skew = await db.tx_execute(conn, "SELECT skew_s FROM agent_clock WHERE agent_id=%(a)s", {"a": agent_id})
        at = min(e.at.replace(tzinfo=e.at.tzinfo or timezone.utc) - timedelta(seconds=skew["skew_s"] if skew else 0), datetime.now(timezone.utc))
        new = await timed.mark_ended(conn, a["id"], e.how, e.output, at)
    return {"id": a["id"], "recorded": new}


@router.post("/v1/agents/{agent_id}/reflex", summary="Agent reports that it carried out a standing order")
async def reflex(agent_id: str, r: ReflexIn, authorization: Annotated[str | None, Header()] = None) -> dict:
    await agent_auth.require_agent_as(authorization, agent_id)
    note = r.model_dump()
    note["event_at"] = r.event_at.replace(tzinfo=r.event_at.tzinfo or timezone.utc)
    for d in note["done"]:
        d["at"], d["params"] = d["at"].replace(tzinfo=d["at"].tzinfo or timezone.utc), d["params"] or {}
    return {"recorded": await autodefense.record_reflex(agent_id, note)}


# --------------------------------------------------------------- DECOY ---------
class DecoyIn(BaseModel):
    name: str
    kind: str = "credential"
    location: str | None = None


class TripIn(BaseModel):
    source: str | None = None   # attacker ip / identity that touched the decoy


@router.get("/defense/decoys", summary="List honeytokens")
async def list_decoys() -> list[dict]:
    """`state` says what is known: 'not confirmed' means no agent has reported the decoy in place,
    so nothing would notice it being touched."""
    return await db.fetch(
        """SELECT id, name, kind, location, host_id, path, confirmed_at, reads_watched, tripped_at, tripped_by,
                  CASE WHEN state = 'tripped' THEN 'tripped' WHEN confirmed_at IS NULL THEN 'not confirmed'
                       WHEN confirmed_at < now() - interval '1 hour' THEN 'lost' ELSE 'armed' END AS state
           FROM honeytokens ORDER BY id""")


@router.post("/defense/decoys/{decoy_id}/rearm", summary="After looking into it, watch a tripped decoy again")
async def rearm_decoy(decoy_id: int, who: Who = "anonymous") -> dict:
    row = await db.execute("UPDATE honeytokens SET state='armed', tripped_at=NULL, tripped_by=NULL, rearmed_at=now() "
                           "WHERE id=%(id)s AND state='tripped' RETURNING id, name", {"id": decoy_id})
    if not row:
        raise HTTPException(409, "this decoy is not tripped")
    return row | {"state": "armed", "by": who}


@router.post("/defense/decoys", summary="Plant a honeytoken")
async def add_decoy(d: DecoyIn) -> dict:
    return await db.execute(
        """INSERT INTO honeytokens (name, kind, location) VALUES (%(n)s,%(k)s,%(l)s)
           RETURNING id, name, kind, location, state""",
        {"n": d.name, "k": d.kind, "l": d.location})


@router.post("/defense/decoys/{decoy_id}/trip", summary="Mark a decoy as touched by hand, for practice (nothing is sent to any host)")
async def trip_decoy(decoy_id: int, t: TripIn, who: Who = "anonymous") -> dict:
    """The real path is the kernel reporting the touch (services/intel-enricher). This only changes the
    record, so it says so. For practice on a real host, use the fire drill."""
    row = await db.execute("UPDATE honeytokens SET state='tripped', tripped_at=now(), tripped_by=%(s)s WHERE id=%(i)s RETURNING id",
                           {"s": f"{t.source or 'practice'} (marked by {who})"[:200], "i": decoy_id})
    if not row:
        raise HTTPException(404, "honeytoken not found")
    return {"id": decoy_id, "state": "tripped", "practice": True, "note": "marked in the record only: no host was touched and nothing was blocked"}


# --------------------------------------------------------------- MEND ----------
class HealIn(BaseModel):
    target: str
    asset_id: str | None = None
    action: str = "restore_baseline"


@router.post("/defense/heal", summary="Put back the known-good copy of a changed file (two people approve)")
async def heal(h: HealIn, who: Who = "anonymous") -> dict:
    """Finds the change on record, and asks for exactly that version to be replaced by the copy the agent
    kept (agent/mend.go). Nothing changes on the host until two people agree and the agent confirms."""
    f = await db.fetch_one("""SELECT id, evidence FROM findings WHERE asset_id=%(a)s AND evidence->'actor'->>'path' = %(p)s AND evidence ? 'agent_id'
                                 AND evidence->>'rule_file' LIKE 'vyrex/fim_%%' ORDER BY last_seen DESC LIMIT 1""", {"a": h.asset_id, "p": h.target})
    j = autodefense.judge({"rule_id": "", "severity": "HIGH", "evidence": f["evidence"]}) if f else None
    act, why = None, "no recorded change of this file by an agent that keeps a good copy of it (MEND_PATHS)"
    if j:
        step = j.steps[0]
        act = await response.create_request(None, response.ActionIn(agent_id=f["evidence"]["agent_id"], action_type=step.action,
                                                                    params=step.params | {"finding_id": f["id"], "reason": j.reason}), who)
    row = await db.execute(
        """INSERT INTO remediations (target, asset_id, action, detail, status, action_id) VALUES (%(t)s,%(a)s,%(act)s,%(d)s,%(s)s,%(i)s)
           RETURNING id, target, asset_id, action, status, action_id, created_at""",
        {"t": h.target, "a": h.asset_id, "act": h.action, "s": "requested" if act else "not_executed", "i": act["id"] if act else None,
         "d": f"waits for two people (action #{act['id']})" if act else f"NOT executed: {why}"})
    return row | {"executed": False, "note": f"nothing has changed yet: action #{act['id']} waits for two people" if act else f"nothing was changed: {why}"}


@router.get("/defense/remediations", summary="File repairs: asked for, and what became of them")
async def remediations(limit: Annotated[int, Query(ge=1, le=500)] = 40) -> list[dict]:
    rows = await db.fetch("""
        SELECT r.id, r.target, r.asset_id, r.action, r.status AS recorded, r.created_at, r.action_id, a.status, a.action_type, a.result->>'output' AS output
          FROM remediations r LEFT JOIN response_actions a ON a.id = r.action_id
        UNION ALL
        SELECT NULL, a.params->>'path', a.agent_id, a.action_type, 'requested', a.created_at, a.id, a.status, a.action_type, a.result->>'output'
          FROM response_actions a WHERE a.action_type IN ('file_rollback', 'rollback_undo', 'baseline_accept')
           AND NOT EXISTS (SELECT 1 FROM remediations r WHERE r.action_id = a.id)
         ORDER BY created_at DESC LIMIT %(n)s""", {"n": limit})
    for r in rows:
        r["state"] = timed.state_of(r) if r["action_id"] else "nothing was changed"
        r["status"] = r["status"] or r["recorded"]
    return rows


# --------------------------------------------------------------- FORGE ---------
PLACEHOLDER_PREFIX = "Placeholder (no logic): "


@router.post("/defense/emulate", summary="Detection-coverage lookup per kill-chain technique (no attack is run)")
async def emulate() -> dict:
    """A coverage LOOKUP, not an emulation: no technique is executed anywhere.

    Review fix D1.7. A technique used to count as 'blocked' if (a) any enabled rule named
    it, including the logic-free placeholder rules /defense/harden creates, or (b) it had
    merely been OBSERVED in findings. Both are circular: harden made emulate report
    success, and seeing an attack is not blocking it. Now:
      * covered  - an enabled rule with real logic names the technique,
      * observed - seen in findings, but no rule covers it (a gap, not a block),
      * gap      - neither.
    `blocked` counts only `covered`; `succeeded` counts the rest, so existing readers of
    those two fields now get the honest numbers.
    """
    observed: set[str] = set()
    # What the detection worker says it really runs. Until it has run once, only the typed list is known.
    running = await db.fetch("SELECT DISTINCT technique FROM sensor_rules WHERE technique IS NOT NULL AND running")
    covered = {str(r["technique"]).split(".")[0] for r in running}
    for r in () if running else await db.fetch(
            "SELECT DISTINCT technique FROM detection_rules WHERE technique IS NOT NULL AND enabled "
            "AND name NOT LIKE %(ph)s AND name NOT LIKE 'Auto-hardening:%%'",
            {"ph": PLACEHOLDER_PREFIX + "%"}):
        if r.get("technique"):
            covered.add(str(r["technique"]).split(".")[0])
    for r in await db.fetch("SELECT DISTINCT attack FROM findings WHERE attack IS NOT NULL"):
        if r.get("attack"):
            observed.add(str(r["attack"]).split(".")[0])
    results = []
    blocked = succeeded = 0
    for tactic, tech in KILLCHAIN:
        state = "covered" if tech in covered else ("observed" if tech in observed else "gap")
        # `result` keeps its old vocabulary for existing readers; `coverage` is the precise one.
        results.append({"tactic": tactic, "technique": tech, "coverage": state,
                        "result": "blocked" if state == "covered" else "would_succeed"})
        blocked += state == "covered"
        succeeded += state != "covered"
    row = await db.execute(
        "INSERT INTO emulations (techniques, blocked, succeeded) VALUES (%(t)s,%(b)s,%(s)s) RETURNING id",
        {"t": json.dumps(results), "b": blocked, "s": succeeded})
    return {"id": row["id"] if row else None, "blocked": blocked, "succeeded": succeeded,
            "results": results, "simulated": True, "counted_from": "rules the detection worker runs" if running else "the rule list; the detection worker has not reported",
            "method": "detection-rule coverage lookup; no technique is actually executed"}


@router.post("/defense/harden", summary="Create DISABLED placeholder rules for coverage gaps (no detection logic)")
async def harden() -> dict:
    """Creates a placeholder per uncovered technique - DISABLED, with no detection logic.

    Review fix D1.7: these used to be inserted ENABLED, which (via emulate) reported the
    gap as closed although the rule detects nothing. A placeholder is a to-do for an
    analyst, so it is created disabled, named as a placeholder, and never counts as
    coverage until someone writes real logic and enables it.
    """
    created = 0
    existing = set()
    for r in await db.fetch("SELECT DISTINCT technique FROM detection_rules WHERE technique IS NOT NULL"):
        if r.get("technique"):
            existing.add(str(r["technique"]).split(".")[0])
    for tactic, tech in KILLCHAIN:
        if tech not in existing:
            await db.execute(
                """INSERT INTO detection_rules (name, source, technique, severity, enabled, logic)
                   VALUES (%(n)s,'sigma',%(tech)s,'high',false,%(l)s)""",
                {"n": f"{PLACEHOLDER_PREFIX}{tactic} ({tech})", "tech": tech,
                 "l": f"PLACEHOLDER - no detection logic. Write a real rule for {tech}, then enable it."})
            created += 1
    return {"hardened": 0, "placeholders_created": created,
            "note": ("placeholder rules were created DISABLED: they contain no detection logic and do not "
                     "count as coverage until an analyst writes the logic and enables them")}
