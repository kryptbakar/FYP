"""Actions that end by themselves, and the checks shared by everyone who can start one.

Two containment actions undo themselves on the host after a number of minutes: `ip_block` (the
kernel counts it down) and `session_pause` (the agent wakes what it froze). They are the only
ones the engine (autodefense.py) or a standing order may start without two people. A person can
request them too, under the ordinary two-person rule.

Ending one early is the safe direction and would happen anyway, so it takes ONE named approver or
administrator, not two. The undo is signed and audited like every other command.
"""
from __future__ import annotations

import asyncio
import ipaddress
import posixpath
import re
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException

from . import audit, db

DDL = """
-- Who started an action: 'person'; 'engine' (app/autodefense.py, alone); 'asked' (the engine asked, two
-- people decide); 'reflex' (a standing order, on the agent).
ALTER TABLE response_actions ADD COLUMN IF NOT EXISTS origin    text NOT NULL DEFAULT 'person';
ALTER TABLE response_actions ADD COLUMN IF NOT EXISTS ends_at   timestamptz;   -- when it undoes itself
ALTER TABLE response_actions ADD COLUMN IF NOT EXISTS ended_at  timestamptz;   -- when the agent said it had
ALTER TABLE agent_clock ADD COLUMN IF NOT EXISTS cert_ends timestamptz;          -- when the agent's own certificate ends (it says so)
ALTER TABLE agent_clock ADD COLUMN IF NOT EXISTS cannot text;                   -- timed actions this host says it cannot do; NULL = it did not say
ALTER TABLE response_actions ADD COLUMN IF NOT EXISTS ended_how text;          -- expired | lifted | replaced
ALTER TABLE response_actions ADD COLUMN IF NOT EXISTS agent_ref text;          -- the agent's own name for it
CREATE UNIQUE INDEX IF NOT EXISTS response_actions_agent_ref ON response_actions (agent_id, agent_ref) WHERE agent_ref IS NOT NULL;
CREATE INDEX IF NOT EXISTS response_actions_in_force ON response_actions (agent_id, action_type) WHERE status = 'completed' AND ended_at IS NULL;

ALTER TABLE defense_decisions ADD COLUMN IF NOT EXISTS dedup_key text;
ALTER TABLE defense_decisions ADD COLUMN IF NOT EXISTS trigger   text;
ALTER TABLE defense_decisions ADD COLUMN IF NOT EXISTS agent_id  text;
ALTER TABLE defense_decisions ADD COLUMN IF NOT EXISTS target    text;
ALTER TABLE defense_decisions ADD COLUMN IF NOT EXISTS event_at  timestamptz;  -- on the server's clock
CREATE UNIQUE INDEX IF NOT EXISTS defense_decisions_once ON defense_decisions (dedup_key) WHERE dedup_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS defense_decisions_action ON defense_decisions (action_id);

ALTER TABLE defense_policy ADD COLUMN IF NOT EXISTS confirmed_by text;
ALTER TABLE defense_policy ADD COLUMN IF NOT EXISTS lapses_at    timestamptz;
ALTER TABLE defense_policy ADD COLUMN IF NOT EXISTS stopped_at   timestamptz;
ALTER TABLE defense_policy ADD COLUMN IF NOT EXISTS stopped_by   text;
ALTER TABLE defense_policy ADD COLUMN IF NOT EXISTS stop_reason  text;
CREATE TABLE IF NOT EXISTS defense_level_requests (
    id bigserial PRIMARY KEY, level text NOT NULL, hours int NOT NULL, requested_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(), status text NOT NULL DEFAULT 'pending',   -- pending | confirmed | cancelled
    decided_by text, decided_at timestamptz);
CREATE TABLE IF NOT EXISTS defense_drills (
    id bigserial PRIMARY KEY, agent_id text NOT NULL, address text NOT NULL, started_by text NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(), action_id bigint);
ALTER TABLE remediations ADD COLUMN IF NOT EXISTS action_id bigint;            -- -> response_actions.id

-- Written by the detection worker (services/intel-enricher/defense.py, same definitions), read here.
CREATE TABLE IF NOT EXISTS sensor_rules (
    file text PRIMARY KEY, title text, technique text, level text, seen_at timestamptz NOT NULL DEFAULT now());
ALTER TABLE sensor_rules ADD COLUMN IF NOT EXISTS running boolean NOT NULL DEFAULT true;
CREATE TABLE IF NOT EXISTS heartbeats (
    name text PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), detail jsonb NOT NULL DEFAULT '{}');
"""

# action -> what ends it early
TIMED = {"ip_block": "ip_unblock", "session_pause": "session_resume"}
UNDO = TIMED | {"reflex_arm": "reflex_disarm"}
TRIGGERS = ("decoy_touched", "sensor_tamper")        # what a standing order can watch for (agent/reflex.go)
MAX_MINUTES = 24 * 60
MAX_ORDER_MINUTES = 60
MAX_ORDER_DAYS = 31
NO_SESSION = 4294967295
SHA256 = re.compile(r"^[0-9a-f]{64}$")
TEST_NET = ipaddress.ip_network("192.0.2.0/24")      # RFC 5737: nobody's address, for fire drills


def cannot(said: str | None) -> dict[str, str]:
    """What a host says it could not do (X-Agent-Cannot): {'ip_block': 'nft is not installed'}."""
    pairs = (item.partition("=") for item in (said or "").split(";"))
    return {k: why or "it did not say why" for k, _, why in pairs if k in TIMED}


def address(value) -> str | None:
    """One ordinary host address in its usual spelling, or None. The agent checks again, with
    what only it knows: its own addresses, gateway, DNS servers and never-block list."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local or str(ip) == "255.255.255.255":
        return None
    return str(ip)


def _whole(value, low: int, high: int) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and low <= value <= high else None


def check_params(action: str, p: dict) -> dict:
    """The parameters to sign, or 400. Nothing the caller added beyond them is signed."""
    def need(ok, text):
        if not ok:
            raise HTTPException(400, f"{action} needs {text}")

    keep = {k: p[k] for k in ("reason", "finding_id", "trigger_finding") if p.get(k) is not None}
    if action in TIMED:
        minutes = _whole(p.get("minutes", 60 if action == "ip_block" else 15), 1, MAX_MINUTES)
        need(minutes, f"params.minutes: 1 to {MAX_MINUTES}")
        if action == "ip_block":
            ip = address(p.get("address"))
            need(ip, "params.address: the IP address of one host")
            return keep | {"address": ip, "minutes": minutes}
        session = _whole(p.get("session"), 1, NO_SESSION - 1)
        need(session, "params.session: the number of one login session")
        need(p.get("user"), "params.user: whose session it is (session numbers restart when the host does)")
        return keep | {"session": session, "user": str(p["user"]), "minutes": minutes}
    if action in ("file_rollback", "baseline_accept"):
        path, key = str(p.get("path") or ""), "bad_sha256" if action == "file_rollback" else "sha256"
        need(path.startswith("/") and posixpath.normpath(path) == path, "params.path: a full path")
        need(p.get(key) == "absent" or SHA256.match(str(p.get(key) or "")), f"params.{key}: the version you looked at")
        return keep | {"path": path, key: p[key]}
    if action == "reflex_arm":
        do = p.get("do")
        need(p.get("trigger") in TRIGGERS, f"params.trigger: one of {list(TRIGGERS)}")
        need(isinstance(do, list) and do and set(do) <= set(TIMED), f"params.do: some of {sorted(TIMED)}, nothing that cannot be undone")
        minutes, days = _whole(p.get("minutes", 15), 1, MAX_ORDER_MINUTES), _whole(p.get("days", 7), 1, MAX_ORDER_DAYS)
        need(minutes, f"params.minutes: 1 to {MAX_ORDER_MINUTES}")
        need(days, f"params.days: 1 to {MAX_ORDER_DAYS}")
        until = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(timespec="seconds")
        # The freeze goes first: it stops the hands on the keyboard.
        return keep | {"trigger": p["trigger"], "do": sorted(set(do), reverse=True), "minutes": minutes, "until": until}
    return p


def target_of(action: str, params: dict) -> str:
    if action == "session_pause":
        return f"{params.get('user')} (session {params.get('session')})"
    if action == "network_isolate":
        return "the whole host"
    return str(params.get("address") or params.get("path") or params.get("trigger") or "")


def undo_params(action: dict) -> dict:
    p = action["params"] or {}
    extra = {"ip_block": {"address": p.get("address")}, "session_pause": {"session": p.get("session")},
             "reflex_arm": {"order": action["id"]}}[action["action_type"]]
    return {"reverses": action["id"], **extra}


# ------------------------------------------------------------------ after the agent answers ---
async def after_result(conn, action_id: int, status: str) -> None:
    """In the transaction that records an agent's result: when does the effect end, what did it
    end, and how long after the event was it in place?"""
    a = await db.tx_execute(conn, "SELECT id, agent_id, action_type, params, completed_at, origin, result FROM response_actions WHERE id=%(i)s", {"i": action_id})
    kind, p = a["action_type"], a["params"] or {}
    if status != "completed" and a["origin"] in ("engine", "asked"):
        await tell(f"failed:{action_id}", "high", f"Not done on {a['agent_id']}: {kind} of {target_of(kind, p)}",
                   str((a["result"] or {}).get("output") or "the agent gave no reason"), action_id, conn)
    if status == "completed":
        if kind in TIMED:
            await db.tx_execute(conn, "UPDATE response_actions SET ends_at = completed_at + make_interval(mins => %(m)s) WHERE id=%(i)s",
                                {"m": int(p.get("minutes") or 0), "i": action_id})
        elif kind == "reflex_arm":
            # A new order for the same trigger replaces the old one on the agent, so also here.
            await db.tx_execute(conn, "UPDATE response_actions SET ends_at = %(u)s::timestamptz WHERE id=%(i)s", {"u": p["until"], "i": action_id})
            await db.tx_execute(conn, """UPDATE response_actions o SET ended_at = now(), ended_how = 'replaced' FROM response_actions n
                WHERE n.id = %(i)s AND o.id <> n.id AND o.agent_id = n.agent_id AND o.action_type = 'reflex_arm'
                  AND o.status = 'completed' AND o.ended_at IS NULL AND o.params->>'trigger' = n.params->>'trigger'""", {"i": action_id})
        elif kind in UNDO.values() and p.get("reverses"):
            await mark_ended(conn, int(p["reverses"]), "lifted", f"by action #{action_id}")
        # Event to contained, in full: from the moment on the host to the agent's confirmation.
        await db.tx_execute(conn, """UPDATE defense_decisions SET executed = true,
                latency_ms = CASE WHEN event_at <= %(t)s THEN round(extract(epoch FROM %(t)s - event_at) * 1000)::int END
             WHERE action_id = %(i)s AND NOT COALESCE(executed, false)""", {"t": a["completed_at"], "i": action_id})


async def mark_ended(conn, action_id: int, how: str, note: str, at: datetime | None = None) -> bool:
    row = await db.tx_execute(conn, "UPDATE response_actions SET ended_at = COALESCE(%(t)s, now()), ended_how = %(h)s "
                              "WHERE id = %(i)s AND ended_at IS NULL RETURNING id", {"i": action_id, "h": how, "t": at})
    if row:
        await audit.append_tx(conn, action_id, "ended", "system", {"how": how, "note": note[:300]})
    return row is not None


def state_of(a: dict, now: datetime | None = None) -> str:
    """What is true of this action right now, in words. Only a result the agent sent counts."""
    status, now = a.get("status"), now or datetime.now(timezone.utc)
    if status != "completed":
        return {"pending_approval": "waiting for two people", "approved": "signed, waiting for the agent",
                "dispatched": "sent, no answer yet", "failed": "failed", "verify_failed": "refused by the agent",
                "rejected": "cancelled", "expired": "expired unapproved"}.get(status, status or "not started")
    if a["action_type"] not in UNDO:
        return "done"
    if a.get("ended_at"):
        return {"lifted": "ended early", "replaced": "replaced"}.get(a.get("ended_how"), "ended")
    if a.get("ends_at") and a["ends_at"] <= now:
        return "ended" if a["action_type"] == "reflex_arm" else "time is up, end not confirmed yet"
    return "in force"


# ------------------------------------------------------- agents waiting for a command -----------
_waiting: set = set()


def wake() -> None:
    """A command was signed: agents holding a poll open look at once instead of a moment later."""
    for loop, event in list(_waiting):
        try:
            loop.call_soon_threadsafe(event.set)
        except RuntimeError:                         # that loop is gone (tests)
            _waiting.discard((loop, event))


async def wait_for_command(timeout: float) -> None:
    me = (asyncio.get_running_loop(), asyncio.Event())
    _waiting.add(me)
    try:
        await asyncio.wait_for(me[1].wait(), timeout)
    except asyncio.TimeoutError:
        pass
    finally:
        _waiting.discard(me)


async def tell(key: str, severity: str, title: str, body: str, ref: int | None = None, conn=None) -> None:
    """A notification in the console. People hear about everything that happened without them."""
    sql = """INSERT INTO notifications (dedup_key, kind, severity, title, body, ref_type, ref_id)
             VALUES (%(k)s, 'system', %(s)s, %(t)s, %(b)s, 'defense', %(r)s) ON CONFLICT (dedup_key) DO NOTHING"""
    p = {"k": f"defense:{key}", "s": severity, "t": title[:200], "b": body[:1000], "r": str(ref or "")}
    await (db.tx_execute(conn, sql, p) if conn is not None else db.execute(sql, p))
