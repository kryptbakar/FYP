"""Findings become cases (incidents), without anybody pressing a button.

Two kinds of case:

* **A host under attack.** Everything the detectors saw on one host belongs together, whatever
  technique each sign was. A break-in uses several techniques, so grouping by technique, as this
  did before, split one attack into single findings, and a single finding never became a case.
  A new sign joins the case that is already open for that host.
* **Weak spots.** Open weaknesses on one host that attackers are known to use, or several
  high-risk ones of the same kind.

A finding a person already put in a case, open or closed, is left alone.
"""
from __future__ import annotations

import hashlib
from collections.abc import Iterable

from . import db
from .attention import ATTACK_SQL, OPEN_SQL, RANK_SQL, WHEN_SQL, plain, rank

SLA_HOURS = {"critical": 4, "high": 24, "medium": 72, "low": 168, "info": 336}
_LOCK = 0x56595245_43415345          # two replicas (or a person and the loop) must not open the same case twice
AUTO = "soc-auto"

ATTACK_TASKS = ("Decide whether this was a real attack", "Look at everything else on {host} in the hour around it",
                "Decide what to contain, and ask for it", "Find out how they got in, and close that way")
WEAK_TASKS = ("Check whether the weakness was already used on {host}", "Install the fix, or accept the risk until a date",
              "Confirm with the next scan that it is gone")


def _worth_a_case(signs: list[dict]) -> bool:
    """One serious sign is enough. Weak ones have to add up across different rules."""
    if any(rank(s["severity"]) >= rank("high") for s in signs):
        return True
    best: dict[str, int] = {}
    for s in signs:
        best[s["rule_id"]] = max(best.get(s["rule_id"], 0), rank(s["severity"]))
    return sum(best.values()) >= 5 and len(best) >= 2      # e.g. two medium rules and a low one


async def _open(conn, uid: str, host: str, title: str, severity: str, by: str, signs: list[dict], tasks: Iterable[str]) -> int | None:
    lines = "\n".join(f"- {s['title'][:120]}" for s in signs[:8]) + (f"\n- and {len(signs) - 8} more" if len(signs) > 8 else "")
    row = await db.tx_execute(conn, """
        INSERT INTO incidents (title, description, severity, status, created_by, correlation_uid, auto_created, host, sla_due)
        VALUES (%(t)s, %(d)s, %(s)s, 'open', %(by)s, %(u)s, true, %(h)s, now() + make_interval(hours => %(sla)s))
        ON CONFLICT (correlation_uid) WHERE correlation_uid IS NOT NULL DO NOTHING RETURNING id""",
        {"t": title[:200], "d": f"Opened by VYREX from {len(signs)} finding(s):\n{lines}", "s": severity, "by": by, "u": uid,
         "h": host, "sla": SLA_HOURS[severity]})
    if row is None:
        return None
    for t in tasks:
        await db.tx_execute(conn, "INSERT INTO case_tasks (incident_id, title) VALUES (%(i)s, %(t)s)",
                            {"i": row["id"], "t": t.format(host=host)})
    await _attach(conn, row["id"], signs)
    return row["id"]


# What the findings name goes on the case as observables, so the case starts with context.
OBSERVE = """
        INSERT INTO case_observables (incident_id, type, value, is_ioc)
        SELECT DISTINCT %(i)s::bigint, o.type, o.value, o.ioc FROM findings f CROSS JOIN LATERAL (VALUES
            ('host', f.asset_id, false), ('cve', f.cve_id, false),
            ('ip', CASE WHEN f.threat_intel IS NULL THEN f.evidence->>'remote_ip' END, false),
            (COALESCE(CASE f.threat_intel->>'type' WHEN 'ip-dst' THEN 'ip' WHEN 'ip-src' THEN 'ip' ELSE f.threat_intel->>'type' END, 'ip'),
             f.threat_intel->>'indicator', true),
            ('user', f.evidence->'actor'->>'login_user', false), ('ip', f.evidence->'actor'->>'login_ip', false)) o(type, value, ioc)
         WHERE f.id = ANY(%(f)s) AND COALESCE(o.value, '') <> ''
        ON CONFLICT (incident_id, type, value) DO NOTHING"""


async def _attach(conn, incident_id: int, signs: list[dict]) -> None:
    for s in signs:
        await db.tx_execute(conn, "INSERT INTO incident_findings (incident_id, finding_id) VALUES (%(i)s, %(f)s) ON CONFLICT DO NOTHING",
                            {"i": incident_id, "f": s["id"]})
    await db.tx_execute(conn, OBSERVE, {"i": incident_id, "f": [s["id"] for s in signs]})


async def _raise(conn, case: dict, severity: str) -> None:
    """A case only gets more serious by itself. Its time to resolve shortens with it."""
    if rank(severity) > rank(case["severity"]):
        await db.tx_execute(conn, """UPDATE incidents SET severity = %(s)s, updated_at = now(),
                sla_due = LEAST(sla_due, now() + make_interval(hours => %(h)s)) WHERE id = %(i)s""",
            {"s": severity, "h": SLA_HOURS[severity], "i": case["id"]})


def _worst(signs: list[dict]) -> dict:
    return max(signs, key=lambda s: (rank(s["severity"]), float(s["risk_score"] or 0)))


def _level(severity: str | None) -> str:
    s = (severity or "medium").lower()
    return s if s in SLA_HOURS else "medium"


_FREE = "NOT EXISTS (SELECT 1 FROM incident_findings l JOIN incidents i ON i.id = l.incident_id WHERE l.finding_id = f.id)"


async def build(by: str = AUTO, min_score: float = 60.0, window_hours: int = 24) -> dict:
    created, joined, waiting = [], [], 0
    async with db.transaction() as conn:
        await db.tx_fetch(conn, "SELECT pg_advisory_xact_lock(%(k)s)", {"k": _LOCK})

        # --- hosts under attack
        rows = await db.tx_fetch(conn, f"""
            SELECT f.id, f.asset_id, f.title, f.severity, f.rule_id, f.attack, f.risk_score, {WHEN_SQL} AS at FROM findings f
             WHERE {OPEN_SQL} AND {ATTACK_SQL} AND f.asset_id IS NOT NULL AND {_FREE}
               AND {WHEN_SQL} > now() - make_interval(hours => %(w)s) ORDER BY at, f.id""", {"w": window_hours})
        hosts: dict[str, list[dict]] = {}
        for r in rows:
            hosts.setdefault(r["asset_id"], []).append(r)
        for host, signs in hosts.items():
            top = _worst(signs)
            case = await db.tx_execute(conn, """SELECT id, severity FROM incidents WHERE host = %(h)s AND starts_with(correlation_uid, 'attack:')
                    AND status IN ('open', 'in_progress') ORDER BY id DESC LIMIT 1 FOR UPDATE""", {"h": host})
            if case:
                await _attach(conn, case["id"], signs)
                await _raise(conn, case, _level(top["severity"]))
                await db.tx_execute(conn, "UPDATE incidents SET updated_at = now() WHERE id = %(i)s", {"i": case["id"]})
                joined.append({"incident_id": case["id"], "host": host, "findings": len(signs)})
            elif _worth_a_case(signs):
                kinds = len({s["rule_id"] for s in signs})
                uid = f"attack:{host}:{signs[0]['id']}"
                new = await _open(conn, uid, host, f"Suspected attack on {host}: {plain(top['title'])}"
                                  + (f" and {kinds - 1} other sign{'s' if kinds > 2 else ''}" if kinds > 1 else ""),
                                  _level(top["severity"]), by, signs, ATTACK_TASKS)
                if new:
                    created.append({"incident_id": new, "correlation_uid": uid, "findings": len(signs), "host": host})
            else:
                waiting += 1

        # --- weak spots: known to be exploited, or several high-risk ones of one kind
        rows = await db.tx_fetch(conn, f"""
            SELECT f.id, f.asset_id, f.title, f.severity, f.attack, f.risk_score, f.cve_id, COALESCE(f.kev, false) AS kev,
                   COALESCE(f.risk_score, 0) >= %(m)s AS high FROM findings f
             WHERE {OPEN_SQL} AND NOT {ATTACK_SQL} AND f.asset_id IS NOT NULL AND {_FREE}
               AND ((f.kev AND {RANK_SQL} >= 4) OR f.risk_score >= %(m)s) ORDER BY f.id""", {"m": min_score})
        groups: dict[tuple[str, str, str], list[dict]] = {}
        for r in rows:
            key = ("exploited", r["asset_id"], "") if r["kev"] else ("weak", r["asset_id"], r["attack"] or "-")
            groups.setdefault(key, []).append(r)
        for (kind, host, technique), members in groups.items():
            prefix = f"{kind}:{host}:" + (f"{technique}:" if technique else "")
            top = _worst(members)
            case = await db.tx_execute(conn, """SELECT id, severity FROM incidents WHERE host = %(h)s AND starts_with(correlation_uid, %(p)s)
                    AND status IN ('open', 'in_progress') ORDER BY id DESC LIMIT 1 FOR UPDATE""", {"h": host, "p": prefix})
            if case:
                await _attach(conn, case["id"], members)
                await _raise(conn, case, _level(top["severity"]))
                joined.append({"incident_id": case["id"], "host": host, "findings": len(members)})
                continue
            if kind == "weak" and len(members) < 2:
                waiting += 1
                continue
            uid = prefix + hashlib.sha256(str(members[0]["id"]).encode()).hexdigest()[:12]
            names = sorted({m["cve_id"] for m in members if m["cve_id"]})
            title = (f"Weaknesses attackers use are open on {host}: {', '.join(names[:3]) or plain(top['title'])}"
                     + (f" and {len(names) - 3} more" if len(names) > 3 else "")) if kind == "exploited" else \
                f"{len(members)} high-risk weaknesses on {host}"
            new = await _open(conn, uid, host, title, _level(top["severity"]), by, members, WEAK_TASKS)
            if new:
                created.append({"incident_id": new, "correlation_uid": uid, "findings": len(members), "host": host})
        # --- what VYREX did or asked for on a host under attack belongs to that host's case. The engine
        # acts before there is a case, so its actions had none and the case page did not show them.
        await db.tx_execute(conn, """
            UPDATE response_actions a SET incident_id = i.id FROM incidents i
             WHERE a.incident_id IS NULL AND a.created_at > now() - make_interval(hours => %(w)s) AND a.created_at > i.created_at - interval '1 hour'
               AND i.status IN ('open', 'in_progress') AND starts_with(i.correlation_uid, 'attack:')
               AND i.host = COALESCE((SELECT k.host_id FROM agent_credentials k WHERE k.agent_id = a.agent_id), a.agent_id)
               AND a.action_type NOT IN ('reflex_arm', 'reflex_disarm') AND NOT EXISTS (SELECT 1 FROM defense_drills d WHERE d.action_id = a.id)""", {"w": window_hours})
    return {"correlated_groups": len(created), "already_present": len(joined), "created": created, "joined": joined,
            "not_enough_yet": waiting}
