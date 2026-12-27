"""The autonomous-defense engine: from a finding to a signed action, without waiting for a person.

It looks at new findings every DEFENSE_INTERVAL_S seconds and does four things with them.

1. `judge` says what a finding calls for. It is a pure function over exact evidence: the
   address, the login session or the file that the host itself reported. A risk score is not a
   reason to act: it describes a weakness, and blocking or freezing nobody in particular helps
   nobody. Those findings stay in the queue for people.
2. `guard` says whether the engine may do it alone right now.
3. If yes, the decision, the action, its signature and the audit records are one transaction, so
   there is never an action without a reason on record or the other way round.
4. If no, two people are asked, or the reason for doing nothing is written down.

What it may do alone, whatever the level: only actions that end by themselves on the host
(timed.TIMED). `response.issue_signed` refuses anything else, so a mistake here cannot isolate a
host or kill a process (PRDS FR-REJ-02). Nothing is called done until the agent says so.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import posixpath
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from . import audit, db, signing, timed
from .config import settings
from .routers import response

log = logging.getLogger("api.autodefense")

ENGINE = "vyrex-sentinel"
# What each level lets the engine do alone.
LEVELS: dict[str, set[str]] = {"advisory": set(), "reversible": {"ip_block"}, "full": {"ip_block", "session_pause"}}
CLOSED = {"false_positive", "risk_accepted", "mitigated", "resolved"}
DRILL_RULE = "vyrex.drill"
_LOCK = 0x56595245_44454631          # one replica runs the engine at a time


@dataclass(frozen=True)
class Step:
    action: str
    params: dict

    @property
    def target(self) -> str:
        return timed.target_of(self.action, self.params)


@dataclass(frozen=True)
class Judgement:
    trigger: str
    reason: str
    steps: list[Step] = field(default_factory=list)


# ------------------------------------------------------------------ 1. what does it call for? ---
def _whose(actor: dict) -> str:
    return f"{actor.get('login_user') or 'someone'}" + (f" from {actor['login_ip']}" if actor.get("login_ip") else "")


def _against_actor(actor: dict, *, block: bool = True) -> list[Step]:
    """Freeze the login session that did it, and cut off the address it came from. A finding made by
    a service has neither, and then there is nothing exact to act on."""
    out, session = [], actor.get("session")
    if actor.get("login_user") and type(session) is int and 0 < session < timed.NO_SESSION:
        out.append(Step("session_pause", {"session": session, "user": actor["login_user"], "minutes": settings.defense_pause_minutes}))
    ip = timed.address(actor.get("login_ip"))
    if ip and block:
        out.append(Step("ip_block", {"address": ip, "minutes": settings.defense_block_minutes}))
    return out


def _mendable(path: str) -> bool:
    if not path.startswith("/") or posixpath.normpath(path) != path:
        return False
    roots = [r.strip().rstrip("/") for r in settings.mend_paths.split(",") if r.strip()]
    return any(path == r or path.startswith(r + "/") for r in roots)


def judge(f: dict) -> Judgement | None:
    """What this finding calls for, or None when it gives nothing exact to act on."""
    ev = f.get("evidence") or {}
    rule, rule_file, severity = f.get("rule_id") or "", ev.get("rule_file") or "", (f.get("severity") or "").upper()
    actor = ev.get("actor") if isinstance(ev.get("actor"), dict) else {}
    if rule == DRILL_RULE:
        ip = timed.address(ev.get("remote_ip"))
        if ip and ipaddress.ip_address(ip) in timed.TEST_NET:
            return Judgement("drill", f"Fire drill #{ev.get('drill_id')}: practice, nobody attacked",
                             [Step("ip_block", {"address": ip, "minutes": 1})])
        return None
    if (f.get("triage_status") or "open") in CLOSED:
        return None
    if rule_file == "vyrex/linux/decoy_touched.yml":
        return Judgement("decoy_touched", f"{_whose(actor)} opened the decoy {actor.get('path') or ev.get('subject')}, "
                         "which no user or program has a reason to open", _against_actor(actor))
    if rule_file == "vyrex/linux/evade_sensor_tamper.yml":
        return Judgement("sensor_tamper", f"{_whose(actor)} tried to switch off this host's recorder", _against_actor(actor))
    if rule == "auth.password_guessing":
        ip, got_in = timed.address(ev.get("remote_ip")), bool(ev.get("got_in"))
        steps = (_against_actor(actor, block=False) if got_in else []) + (
            [Step("ip_block", {"address": ip, "minutes": settings.defense_block_minutes})] if ip else [])
        return Judgement("password_guessing", f"{ip} failed to log in on {ev.get('connections')} separate connections in "
                         f"{ev.get('window') or 'a few minutes'}" + (", and then got in" if got_in else ""), steps)
    if f.get("source_tool") in ("misp", "watchlist") and severity in ("HIGH", "CRITICAL"):
        ip = timed.address(ev.get("remote_ip"))
        # A critical indicator means this host may already be taken over: people are asked to cut it off.
        return Judgement("known_bad_address", f"this host talked to {ip}, which {'this site has on its watch list' if f['source_tool'] == 'watchlist' else 'the threat-intelligence list names as malicious'}",
                         ([Step("ip_block", {"address": ip, "minutes": settings.defense_block_minutes * 4})]
                          + ([Step("network_isolate", {})] if severity == "CRITICAL" else [])) if ip else [])
    if rule_file == "vyrex/yara_match.yml" and str(actor.get("path") or "").startswith("/"):
        return Judgement("malware_file", f"{actor['path']} matches a malware pattern",
                         [Step("file_quarantine", {"path": actor["path"]})])
    if rule_file.startswith("vyrex/fim_") and _mendable(str(actor.get("path") or "")):
        now = "absent" if actor.get("change") == "deleted" else actor.get("sha256")
        if now == "absent" or timed.SHA256.match(str(now or "")):
            return Judgement("protected_file_changed", f"{actor['path']} was {actor.get('change') or 'changed'}; the agent keeps a good copy",
                             [Step("file_rollback", {"path": actor["path"], "bad_sha256": now})])
        return None
    if severity == "CRITICAL" and f.get("source_tool") == "sigma":
        steps = _against_actor(actor, block=False)
        if steps:
            return Judgement("critical_detection", f"{f.get('title') or rule}, done in the login session of {_whose(actor)}", steps)
    return None


# ------------------------------------------------------------------------- the policy in force ---
async def policy(conn=None) -> dict:
    """The level in force now. Above advisory it needs two people's yes that has not lapsed, and no
    emergency stop; anything missing means advisory. With `conn`, the row stays locked until that
    transaction ends, so an emergency stop and a signature cannot cross."""
    row = (await db.tx_execute(conn, "SELECT * FROM defense_policy WHERE id=1 FOR SHARE") if conn is not None
           else await db.fetch_one("SELECT * FROM defense_policy WHERE id=1")) or {"level": "advisory"}
    chosen, lapses, why = row["level"], row.get("lapses_at"), None
    if row.get("stopped_at"):
        why = f"stopped by {row['stopped_by']}" + (f": {row['stop_reason']}" if row.get("stop_reason") else "")
    elif chosen != "advisory" and (lapses is None or not row.get("confirmed_by")):
        why = f"'{chosen}' was set before a second person had to agree, so it does not count. Ask for it again"
    elif chosen != "advisory" and lapses <= datetime.now(timezone.utc):
        why = f"the agreement on '{chosen}' lapsed at {lapses:%Y-%m-%d %H:%M} UTC"
    level = chosen if why is None and chosen in LEVELS else "advisory"
    pending = await db.fetch_one("""SELECT id, level, hours, requested_by, created_at FROM defense_level_requests
                                     WHERE status='pending' AND created_at > now() - interval '1 hour' ORDER BY id DESC LIMIT 1""")
    return {"level": level, "chosen": chosen, "why_advisory": why, "stopped": bool(row.get("stopped_at")),
            "stopped_by": row.get("stopped_by"), "stopped_at": row.get("stopped_at"), "lapses_at": lapses,
            "updated_by": row.get("updated_by"), "confirmed_by": row.get("confirmed_by"), "updated_at": row.get("updated_at"),
            "acts_alone": sorted(LEVELS[level]), "pending": pending}


# ------------------------------------------------------------ 2. may it do this alone, now? ------
@dataclass(frozen=True)
class Hold:
    code: str
    text: str
    ask: bool = True          # False: do not even ask people
    per: str = "%Y-%m-%dT%H"  # how often the same hold is written down again


def _networks(raw: str) -> list:
    out = []
    for item in raw.split(","):
        if item.strip():
            try:
                out.append(ipaddress.ip_network(item.strip(), strict=False))
            except ValueError:
                log.error("DEFENSE_NEVER_BLOCK: %r is not an address or network", item)
    return out


_RECENT = """
SELECT count(*) FILTER (WHERE agent_id = %(a)s AND origin = 'engine') AS host,
       count(*) FILTER (WHERE origin = 'engine') AS fleet,
       count(*) FILTER (WHERE origin = 'engine' AND status IN ('failed', 'verify_failed')) AS failed,
       count(DISTINCT agent_id) FILTER (WHERE action_type = 'ip_block' AND params->>'address' = %(ip)s
                                          AND status = 'completed') AS hosts
  FROM response_actions WHERE created_at > now() - interval '1 hour' AND action_type = ANY(%(timed)s)
   AND NOT (params ? 'drill_id')
"""


async def guard(conn, f: dict, agent: str, trigger: str, step: Step, pol: dict, event_at: datetime) -> Hold | None:
    """Why the engine must not do this alone, or None. The first reason wins."""
    drill = trigger == "drill"
    if step.action not in response.allowed_actions():
        return Hold("not_allowed_here", f"this site does not allow {step.action} (RESPONSE_ALLOWED_ACTIONS)", ask=False, per="%Y-%m-%d")
    if step.action == "ip_block":
        ip = ipaddress.ip_address(step.params["address"])
        if any(ip in n for n in _networks(settings.defense_never_block) if n.version == ip.version):
            return Hold("never_block", f"{ip} is on this site's never-block list", ask=False, per="%Y-%m-%d")
    refused = await response.credential_refusal(conn, agent)
    if refused:
        return Hold("no_agent", refused, ask=False)
    if drill:
        ev = f["evidence"]
        known = await db.tx_execute(conn, """SELECT 1 AS ok FROM defense_drills WHERE id = %(i)s AND agent_id = %(a)s AND address = %(ip)s
                                              AND started_at > now() - interval '15 minutes'""",
                                    {"i": int(ev.get("drill_id") or 0), "a": agent, "ip": step.params["address"]})
        if not known:
            return Hold("unknown_drill", "nobody started this drill here", ask=False)
        return Hold("stopped", "autonomous defense is stopped", ask=False) if pol["stopped"] else None
    host = await db.tx_execute(conn, "SELECT cannot FROM agent_clock WHERE agent_id = %(a)s", {"a": agent})
    if why := timed.cannot(host and host["cannot"]).get(step.action):
        return Hold("host_cannot", f"this host cannot do it: {why}", ask=False)
    no = await db.tx_execute(conn, """SELECT id, status, rejected_by FROM response_actions WHERE agent_id = %(a)s AND action_type = %(t)s
            AND params @> %(p)s AND (status = 'rejected' AND rejected_by <> %(me)s AND created_at > now() - interval '24 hours'
                                     OR ended_how = 'lifted' AND ended_at > now() - interval '24 hours')
            ORDER BY id DESC LIMIT 1""",
                             {"a": agent, "t": step.action, "me": ENGINE, "p": json.dumps(
                                 {k: v for k, v in step.params.items() if k in ("address", "session", "user", "path", "bad_sha256")})})
    if no:
        return Hold("people_said_no", f"a person {'said no to' if no['status'] == 'rejected' else 'ended'} the same action in the last "
                    f"24 hours (#{no['id']})", ask=False, per="%Y-%m-%d")
    if step.action not in timed.TIMED:
        return Hold("needs_two_people", "this cannot undo itself, so two people always decide")
    if step.action not in LEVELS[pol["level"]]:
        return Hold("level", pol["why_advisory"] or f"at level '{pol['level']}' the engine only asks for this")
    if {agent, f.get("asset_id")} & {h.strip() for h in settings.defense_protected_hosts.split(",") if h.strip()}:
        return Hold("protected_host", "this host is on the list where people decide (DEFENSE_PROTECTED_HOSTS)")
    age = (datetime.now(timezone.utc) - event_at).total_seconds()
    if age > settings.defense_fresh_s:
        return Hold("too_old", f"it happened {age / 60:.0f} minutes ago: too late to act without asking")
    n = await db.tx_execute(conn, _RECENT, {"a": agent, "ip": step.params.get("address"), "timed": list(timed.TIMED)})
    if n["failed"] >= settings.defense_max_failures_hour:
        return Hold("failing", f"{n['failed']} automatic actions failed in the last hour: something is wrong, so people decide")
    if n["host"] >= settings.defense_max_per_host_hour:
        return Hold("host_limit", f"already {n['host']} automatic actions on this host in the last hour")
    if n["fleet"] >= settings.defense_max_per_hour:
        return Hold("fleet_limit", f"already {n['fleet']} automatic actions in the last hour")
    if step.action == "ip_block" and n["hosts"] >= settings.defense_max_hosts_per_address:
        return Hold("shared_address", f"{step.target} is already blocked on {n['hosts']} hosts: it may be an address many people share")
    return None


async def _answered(conn, agent: str, step: Step, event_at: datetime) -> bool:
    """Is the same action on the same target waiting, on its way or in force, or was it carried out
    after this event? What someone did in the second before they were frozen is not a new reason."""
    same = {k: v for k, v in step.params.items() if k in ("address", "session", "user", "path")}
    return await db.tx_execute(conn, """SELECT 1 AS x FROM response_actions WHERE agent_id = %(a)s AND action_type = %(t)s AND params @> %(p)s
          AND (status IN ('pending_approval', 'approved') OR status = 'dispatched' AND dispatched_at > now() - interval '15 minutes'
               OR status = 'completed' AND (completed_at >= %(e)s OR ended_at IS NULL AND ends_at > now())) LIMIT 1""",
                               {"a": agent, "t": step.action, "p": json.dumps(same), "e": event_at}) is not None


async def _longer_each_time(conn, agent: str, step: Step) -> Step:
    """An address that comes back is blocked twice as long as the time before, up to a day."""
    if step.action != "ip_block":
        return step
    n = await db.tx_execute(conn, """SELECT count(*) AS n FROM response_actions WHERE agent_id = %(a)s AND action_type = 'ip_block'
          AND status = 'completed' AND params->>'address' = %(ip)s AND created_at > now() - interval '24 hours'""",
                            {"a": agent, "ip": step.params["address"]})
    return Step(step.action, step.params | {"minutes": min(step.params["minutes"] * 2 ** min(n["n"], 10), timed.MAX_MINUTES)})


# ------------------------------------------------------------------------ 3. and 4. do it --------
async def _decide(conn, key: str, f: dict, agent: str, j: Judgement, step: Step, mode: str, reason: str,
                  action_id: int | None, event_at: datetime) -> int | None:
    row = await db.tx_execute(conn, """INSERT INTO defense_decisions (finding_id, asset_id, title, verdict, action_type, blast, mode, executed,
              action_id, reason, dedup_key, trigger, agent_id, target, event_at)
           VALUES (%(f)s,%(as)s,%(t)s,'CONTAIN',%(ac)s,%(b)s,%(m)s,false,%(ai)s,%(r)s,%(k)s,%(tr)s,%(ag)s,%(ta)s,%(e)s)
           ON CONFLICT (dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING RETURNING id""",
                              {"f": f.get("id"), "as": f.get("asset_id"), "t": f.get("title"), "ac": step.action,
                               "b": "low" if step.action == "ip_block" else "med" if step.action == "session_pause" else "high",
                               "m": mode, "ai": action_id, "r": reason, "k": key, "tr": j.trigger, "ag": agent, "ta": step.target, "e": event_at})
    return row["id"] if row else None


async def _event_time(ev: dict, agent: str) -> datetime | None:
    """When it happened, on the server's clock: the host's time less its measured clock error."""
    try:
        at = datetime.fromisoformat(str(ev.get("last_event_at")).replace("Z", "+00:00"))
    except ValueError:
        return None
    at = at if at.tzinfo else at.replace(tzinfo=timezone.utc)
    skew = await db.fetch_one("SELECT skew_s FROM agent_clock WHERE agent_id = %(a)s", {"a": agent})
    return at - timedelta(seconds=skew["skew_s"] if skew else 0)


DOES = {"ip_block": "Blocking {t} on {h} for {m} minutes", "session_pause": "Freezing the login session of {t} on {h} for {m} minutes"}
ASKS = {"ip_block": "block {t} on {h}", "session_pause": "freeze the login session of {t} on {h}", "file_quarantine": "quarantine {t} on {h}",
        "file_rollback": "put back the good copy of {t} on {h}", "network_isolate": "cut {h} off from the network"}


def once(f: dict, j: Judgement, step: Step) -> str:
    """One event leads to one decision per action. The host's own time stamp, not our reading of it."""
    ev = f["evidence"]
    return f"{j.trigger}:{ev['agent_id']}:{step.action}:{step.target}:{ev['last_event_at']}"


async def handle(f: dict, j: Judgement, step: Step) -> str | None:
    """One step of one finding. Returns the mode it was recorded under, or None if there was nothing new."""
    ev = f["evidence"]
    agent = str(ev["agent_id"])
    event_at = await _event_time(ev, agent)
    if event_at is None:
        return None
    key, now = once(f, j, step), datetime.now(timezone.utc)
    async with db.transaction() as conn:
        if await _answered(conn, agent, step, event_at):
            return None
        pol = await policy(conn)
        hold = await guard(conn, f, agent, j.trigger, step, pol, event_at)
        base = {"reason": j.reason, "finding_id": f["id"]} | ({"drill_id": ev.get("drill_id")} if j.trigger == "drill" else {})
        if hold is None and not signing.signing_available():
            hold = Hold("no_key", "the command signing key is missing, so nothing can be signed", ask=False)
        if hold is not None and hold.ask:
            open_ = await db.tx_execute(conn, "SELECT count(*) AS n FROM response_actions WHERE status='pending_approval' AND requested_by=%(me)s", {"me": ENGINE})
            if open_["n"] >= settings.defense_max_open_proposals:
                hold = Hold("queue_full", f"{open_['n']} requests from the engine are already waiting for people", ask=False)
        if hold is not None and not hold.ask:
            did = await _decide(conn, f"held:{j.trigger}:{agent}:{step.action}:{step.target}:{hold.code}:{now.strftime(hold.per)}", f, agent, j, step, "held",
                                f"{j.reason}. Nothing was done: {hold.text}", None, event_at)
            return "held" if did else None
        step = await _longer_each_time(conn, agent, step) if j.trigger != "drill" else step
        if hold is None:
            mode, reason = "autonomous", j.reason
            aid = await response.issue_signed(
                conn, agent, step.action, step.params | base, ENGINE, origin="engine",
                approval={"approver": "autonomy-policy", "source": "policy", "level": pol["level"], "at": now.isoformat(),
                          "agreed_by": [pol["updated_by"], pol["confirmed_by"]] if j.trigger != "drill" else ["drill"]},
                why={"trigger": j.trigger, "finding_id": f["id"], "event_at": event_at.isoformat()})
        else:
            mode, reason = "two_person_queued", f"{j.reason}. Two people decide: {hold.text}"
            row = await response.request_two_person(conn, agent, step.action, step.params | base, ENGINE, origin="asked")
            aid = row["id"]
        did = await _decide(conn, key, f, agent, j, step, mode, reason, aid, event_at)
        if did is None:                    # another replica was faster: take this one back
            raise _Lost
    timed.wake()
    if j.trigger != "drill":
        words = {"t": step.target, "h": f.get("asset_id"), "m": step.params.get("minutes")}
        if mode == "autonomous":
            await timed.tell(f"act:{aid}", "high", DOES[step.action].format(**words), reason, aid)
        else:
            await timed.tell(f"ask:{aid}", "high", "Two people needed to " + ASKS[step.action].format(**words), reason, aid)
    return mode


class _Lost(Exception):
    pass


_CANDIDATES = """
SELECT id, asset_id, domain, rule_id, title, severity, source_tool, evidence, COALESCE(triage_status, 'open') AS triage_status
  FROM findings
 WHERE last_seen > now() - make_interval(secs => %(s)s) AND evidence ? 'agent_id' AND evidence ? 'last_event_at'
   AND (severity IN ('HIGH', 'CRITICAL') OR rule_id = %(drill)s OR evidence->>'rule_file' LIKE 'vyrex/fim_%%')
 ORDER BY (severity = 'CRITICAL') DESC, last_seen DESC LIMIT 500
"""


async def run_pass() -> dict:
    """One look at the new findings."""
    out = {"looked_at": 0, "autonomous": 0, "two_person_queued": 0, "held": 0, "busy": False}
    async with db.transaction() as gate:
        got = await db.tx_execute(gate, "SELECT pg_try_advisory_xact_lock(%(k)s) AS ok", {"k": _LOCK})
        if not got["ok"]:
            return out | {"busy": True}
        # Requests expire after ACTION_EXPIRY_HOURS; an event older than that is history.
        found = await db.fetch(_CANDIDATES, {"s": settings.action_expiry_hours * 3600, "drill": DRILL_RULE})
        out["looked_at"] = len(found)
        todo = [(f, j, step) for f in found if (j := judge(f)) for step in j.steps]
        done = {r["dedup_key"] for r in await db.fetch("SELECT dedup_key FROM defense_decisions WHERE dedup_key = ANY(%(k)s)",
                                                        {"k": [once(*t) for t in todo]})}
        for f, j, step in todo:
            if once(f, j, step) in done:
                continue
            try:
                mode = await handle(f, j, step)
            except _Lost:
                mode = None
            except Exception:  # noqa: BLE001 - one odd finding must not stop the others
                log.exception("finding %s: %s not handled", f["id"], step.action)
                mode = None
            if mode:
                out[mode] += 1
    return out


# -------------------------------------------------------- ending things early, and stopping all ---
async def undo(action_id: int, who: str, how: str) -> dict:
    """End one timed action or standing order now. One person is enough: it is the state the host would
    return to by itself. Signed and audited like every command."""
    async with db.transaction() as conn:
        a = await db.tx_execute(conn, "SELECT * FROM response_actions WHERE id = %(i)s FOR UPDATE", {"i": action_id})
        if a is None or a["action_type"] not in timed.UNDO:
            raise LookupError(f"action #{action_id} is not one that ends early here")
        if a["ended_at"] or a["status"] not in ("completed", "dispatched"):
            raise ValueError(f"action #{action_id} is not in force: {timed.state_of(a)}")
        open_ = await db.tx_execute(conn, """SELECT id FROM response_actions WHERE action_type = %(t)s AND (params->>'reverses')::bigint = %(i)s
                AND (status = 'approved' OR status = 'dispatched' AND dispatched_at > now() - interval '1 minute')""",
                                    {"t": timed.UNDO[a["action_type"]], "i": action_id})
        if open_:
            raise ValueError(f"already on its way (#{open_['id']})")
        uid = await response.issue_signed(conn, a["agent_id"], timed.UNDO[a["action_type"]], timed.undo_params(a), who, origin="person",
                                          approval={"approver": who, "source": how, "at": datetime.now(timezone.utc).isoformat()},
                                          why={"undoes": action_id})
        await audit.append_tx(conn, action_id, "undo_requested", who, {"by_action": uid, "source": how})
    timed.wake()
    return {"id": uid, "undoes": action_id, "agent_id": a["agent_id"], "action_type": timed.UNDO[a["action_type"]]}


async def emergency_stop(who: str, how: str, reason: str, lift: bool) -> dict:
    """Nothing automatic from this moment on: the engine only asks, commands not yet fetched are
    withdrawn, standing orders are called back and, with `lift`, what is in force is ended."""
    async with db.transaction() as conn:
        # The row lock waits for a decision being signed right now, so the lists below include it.
        await db.tx_execute(conn, """INSERT INTO defense_policy (id, level, updated_by, stopped_at, stopped_by, stop_reason)
                VALUES (1, 'advisory', %(w)s, now(), %(w)s, %(r)s) ON CONFLICT (id) DO UPDATE SET level = 'advisory', updated_by = %(w)s,
                updated_at = now(), confirmed_by = NULL, lapses_at = NULL, stopped_at = now(), stopped_by = %(w)s, stop_reason = %(r)s""",
                            {"w": who, "r": reason or None})
        await db.tx_execute(conn, "UPDATE defense_level_requests SET status='cancelled', decided_by=%(w)s, decided_at=now() WHERE status='pending'", {"w": who})
        withdrawn = await db.tx_fetch(conn, """UPDATE response_actions SET status='rejected', rejected_by=%(w)s, closed_at=now(), closed_reason='emergency stop'
                WHERE status='approved' AND origin='engine' RETURNING id""", {"w": who})
        for w in withdrawn:
            await audit.append_tx(conn, w["id"], "rejected", who, {"reason": "emergency stop"})
        await audit.append_tx(conn, None, "defense_stopped", who, {"reason": reason, "lift": lift, "source": how, "withdrawn": len(withdrawn)})
    active = await db.fetch("""SELECT id, agent_id, action_type FROM response_actions WHERE ended_at IS NULL
            AND (status = 'completed' AND ends_at > now() OR status = 'dispatched' AND dispatched_at > now() - interval '5 minutes')
            AND (action_type = 'reflex_arm' OR %(l)s AND origin IN ('engine', 'reflex') AND action_type = ANY(%(t)s))""",
                            {"l": lift, "t": list(timed.TIMED)})
    asked, failed = [], []
    for a in active:
        try:
            await undo(a["id"], who, how)
            asked.append(a)
        except (LookupError, ValueError):
            pass                                     # it ended in the meantime, or its end is on the way
        except Exception as e:  # noqa: BLE001 - one that cannot be signed must not hide the others
            failed.append({"id": a["id"], "why": str(e)[:200]})
    quiet = await db.fetch("SELECT agent_id FROM agent_clock WHERE agent_id = ANY(%(a)s) AND seen_at < now() - interval '1 minute'",
                           {"a": sorted({a["agent_id"] for a in asked})})
    return {"stopped": True, "withdrawn": len(withdrawn), "ending": sum(a["action_type"] != "reflex_arm" for a in asked),
            "orders_called_back": sum(a["action_type"] == "reflex_arm" for a in asked), "failed": failed,
            "not_reached_yet": [q["agent_id"] for q in quiet]}


# --------------------------------------------------------------- what an agent did by itself -----
async def host_of(agent: str) -> str:
    row = await db.fetch_one("SELECT host_id FROM agent_credentials WHERE agent_id = %(a)s", {"a": agent})
    return (row or {}).get("host_id") or agent


async def record_reflex(agent: str, note: dict) -> int:
    """An agent carried out a standing order and tells us now. Returns how many actions were new."""
    order = await db.fetch_one("SELECT id, params, approvals FROM response_actions WHERE id = %(o)s AND agent_id = %(a)s AND action_type = 'reflex_arm'",
                               {"o": note["order"], "a": agent})
    known = bool(order) and order["params"].get("trigger") == note["trigger"]
    skew = await db.fetch_one("SELECT skew_s FROM agent_clock WHERE agent_id = %(a)s", {"a": agent})
    off, host, ev, new = timedelta(seconds=skew["skew_s"] if skew else 0), await host_of(agent), note["event"], 0
    who = ev.get("login_user") or ev.get("user") or "someone"
    reason = (f"{who}" + (f" from {ev['login_ip']}" if ev.get("login_ip") else "")
              + (f" opened the decoy {ev.get('path')}" if note["trigger"] == "decoy_touched" else " tried to switch off the recorder")
              + (f"; standing order #{note['order']} was agreed beforehand" if known else f"; standing order #{note['order']} is not known here"))
    async with db.transaction() as conn:
        for d in note["done"]:
            at = min(d["at"] - off, datetime.now(timezone.utc))
            params = {k: v for k, v in d["params"].items() if k in ("address", "session", "user", "minutes")} | {"reason": reason, "order": note["order"]}
            row = await db.tx_execute(conn, """INSERT INTO response_actions (agent_id, action_type, params, status, requested_by, approvals, origin,
                        agent_ref, result, created_at, approved_at, dispatched_at, completed_at, ends_at)
                    VALUES (%(a)s,%(t)s,%(p)s,%(s)s,%(by)s,%(ap)s,'reflex',%(ref)s,%(r)s,%(at)s,%(at)s,%(at)s,%(at)s,
                            CASE WHEN %(s)s::text = 'completed' THEN %(at)s::timestamptz + make_interval(mins => %(m)s) END)
                    ON CONFLICT (agent_id, agent_ref) WHERE agent_ref IS NOT NULL DO NOTHING RETURNING id""",
                                      {"a": agent, "t": d["type"], "p": json.dumps(params), "s": "completed" if d["ok"] else "failed",
                                       "by": f"standing-order:{note['order']}", "ap": json.dumps(order["approvals"] if known else []), "ref": d["ref"],
                                       "r": json.dumps({"status": "completed" if d["ok"] else "failed", "output": d["output"]}), "at": at,
                                       "m": int(params.get("minutes") or 0)})
            if row is None:
                continue                              # told twice
            new += 1
            await audit.append_tx(conn, row["id"], "reflex", f"agent:{agent}",
                                  {"order": note["order"], "known_order": known, "trigger": note["trigger"], "action_type": d["type"],
                                   "params": params, "ok": d["ok"], "output": d["output"][:500], "at": at.isoformat()})
            await db.tx_execute(conn, """INSERT INTO defense_decisions (asset_id, title, verdict, action_type, blast, mode, executed, action_id, reason,
                        latency_ms, dedup_key, trigger, agent_id, target, event_at)
                    VALUES (%(h)s,%(ti)s,'CONTAIN',%(t)s,'low','reflex',%(ok)s,%(i)s,%(r)s,%(ms)s,%(k)s,%(tr)s,%(a)s,%(ta)s,%(e)s)
                    ON CONFLICT (dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING""",
                                {"h": host, "ti": f"Standing order #{note['order']} on {host}", "t": d["type"], "ok": d["ok"], "i": row["id"], "r": reason,
                                 "ms": note["took_ms"], "k": f"reflex:{agent}:{d['ref']}", "tr": note["trigger"], "a": agent,
                                 "ta": timed.target_of(d["type"], params), "e": note["event_at"] - off})
            await timed.tell(f"reflex:{row['id']}", "high" if known else "critical",
                             (f"{host} acted on its standing order: " if known else f"{host} acted on an order this server does not know: ")
                             + (DOES[d["type"]].format(t=timed.target_of(d["type"], params), h=host, m=params.get("minutes")) if d["ok"]
                                else f"{d['type']} did not work"), reason + ". " + d["output"], row["id"], conn)
    return new


# ------------------------------------------------------------------------------ housekeeping ----
async def tidy() -> None:
    """What no request triggers: expiry, commands nobody fetched, ends nobody confirmed."""
    await response.expire_stale()
    async with db.transaction() as conn:
        # The agent refuses a command older than COMMAND_TTL_SEC (15 minutes) anyway.
        for r in await db.tx_fetch(conn, """UPDATE response_actions SET status='expired', closed_at=now(), closed_reason='the agent did not fetch it in time'
                WHERE status='approved' AND origin='engine' AND approved_at < now() - interval '10 minutes' RETURNING id"""):
            await audit.append_tx(conn, r["id"], "expired", "system", {"reason": "the agent did not fetch it in time"})
    for r in await db.fetch("""SELECT id, agent_id, action_type, params FROM response_actions WHERE status='completed' AND ended_at IS NULL
            AND action_type = ANY(%(t)s) AND ends_at BETWEEN now() - interval '1 day' AND now() - interval '5 minutes'""", {"t": list(timed.TIMED)}):
        await timed.tell(f"unconfirmed:{r['id']}", "medium", f"No word that action #{r['id']} has ended on {r['agent_id']}",
                         f"{r['action_type']} of {timed.target_of(r['action_type'], r['params'])} should have ended by itself. The host may be off or cut off.", r["id"])


async def beat(detail: dict) -> None:
    await db.execute("""INSERT INTO heartbeats (name, detail) VALUES ('engine', %(d)s)
                        ON CONFLICT (name) DO UPDATE SET at = now(), detail = EXCLUDED.detail""", {"d": json.dumps(detail)})


async def run_forever() -> None:
    every, last_tidy, failing = settings.defense_interval_s, 0.0, False
    loop = asyncio.get_running_loop()
    log.info("autonomous defense: looking at new findings every %g s", every)
    while True:
        started = loop.time()
        try:
            seen = await run_pass()
            if started - last_tidy > 30:
                await tidy()
                last_tidy = started
            if not seen["busy"]:
                await beat({"every_s": every, **seen})
            if any(seen[k] for k in ("autonomous", "two_person_queued", "held")):
                log.info("autonomous defense: %s", seen)
            failing = False
        except Exception:  # noqa: BLE001 - a database blip must not end the engine
            if not failing:
                log.exception("autonomous defense: this pass failed; trying again")
            failing = True
        await asyncio.sleep(max(0.2, every - (loop.time() - started)))


def start() -> asyncio.Task | None:
    return asyncio.create_task(run_forever(), name="autodefense") if settings.defense_interval_s > 0 else None


async def stop(task: asyncio.Task | None) -> None:
    if task is not None:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
