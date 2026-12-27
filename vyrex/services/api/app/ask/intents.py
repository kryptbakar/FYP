"""The closed list of questions Ask VYREX can answer.

`needs` holds alternatives: one of the sets must be in the question. `accepts` are concepts
that may also appear without changing the answer. `endpoint` is the existing endpoint that
shows the same data; the caller must be allowed to read THAT. Every SQL is read-only and
takes its values as parameters. `row` turns one row into (text, citation type, citation id).
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, replace

from .. import timed
from ..attention import ATTACK_SQL, WHEN_SQL

OPEN = "COALESCE(f.triage_status,'open') NOT IN ('false_positive','risk_accepted','mitigated','resolved')"
SEV = "(%(severity)s::text IS NULL OR lower({0}.severity) = %(severity)s)"
HOST = "(%(host)s::text IS NULL OR {0}.asset_id = %(host)s)"
F = "f.id, f.title, f.asset_id, f.severity, f.cve_id, f.risk_score, count(*) OVER () AS total"


def alt(*sets: str) -> tuple[frozenset, ...]:
    return tuple(frozenset(s.split()) for s in sets)


def when(t) -> str:
    return t.strftime("%Y-%m-%d %H:%M UTC") if t else "never"


def finding(r: dict, extra: str = "") -> tuple[str, str, str]:
    score = "not scored" if r.get("risk_score") is None else f"risk {float(r['risk_score']):.0f}"
    return f"{r['title']} on {r['asset_id'] or 'no host'} ({r['severity'] or 'no severity'}, {score}){extra}", "finding", r["id"]


@dataclass(frozen=True)
class Intent:
    name: str
    example: str
    needs: tuple[frozenset, ...]
    accepts: frozenset
    sql: str
    row: Callable[[dict], tuple[str, str, object]]
    answer: str                       # {n} is the total the query counted
    none: str
    endpoint: str
    slots: tuple[str, ...] = ()
    optional: tuple[str, ...] = ()
    tables: tuple[str, ...] = field(default=())
    days: int = 7                     # how far back when the question does not say


def I(name, example, needs, accepts, sql, row, answer, none, endpoint, slots=(), optional=(), tables=()):  # noqa: E743
    return Intent(name, example, alt(*needs), frozenset(accepts.split()), sql, row, answer, none, endpoint, slots, optional, tables)


def attack(r: dict) -> tuple[str, str, object]:
    if r["id"] is None:
        return f"{r['title']}. A quiet screen means nothing until it runs again", "check", "detection"
    text, kind, ident = finding(r)
    who = " by ".join(filter(None, (r["exe"], r["who"])))
    return f"{text}, {when(r['at'])}{', ' + who if who else ''}", kind, ident


INTENTS: tuple[Intent, ...] = (
    I("attacks", "are we under attack", ["ATTACK", "SAFE", "WRONG", "ATTACK RECENT", "ATTACK CHANGE", "WRONG CHANGE"],
      "ATTACK SAFE WRONG OPEN RECENT CHANGE COUNT HOST WHO AFFECT VULN WHEN",
      f"""WITH s AS (SELECT {F}, {WHEN_SQL} AS at, f.evidence->'actor'->>'exe' AS exe, f.evidence->'actor'->>'user' AS who FROM findings f
              WHERE {ATTACK_SQL} AND {OPEN} AND {WHEN_SQL} > now() - make_interval(secs => %(days)s * 86400)
                AND {SEV.format('f')} AND {HOST.format('f')} ORDER BY at DESC, f.id DESC LIMIT %(limit)s)
          SELECT * FROM (SELECT NULL::bigint AS id, title, NULL AS asset_id, NULL AS severity, NULL AS cve_id, NULL::numeric AS risk_score,
                                COALESCE((SELECT max(total) FROM s), 0) AS total, now() AS at, NULL AS exe, NULL AS who
                           FROM self_checks WHERE name = 'detection' AND NOT ok
                         UNION ALL SELECT id, title, asset_id, severity, cve_id, risk_score, total, at, exe, who FROM s) x ORDER BY at DESC""",
      attack, "{n} open sign(s) of an attack in the last {days} day(s), newest first.",
      "No open sign of an attack in the last {days} day(s). That is what the sensors saw, not a promise.", "/findings",
      (), ("severity", "host", "limit", "days"), ("self_checks",)),
    I("vyrex_health", "is VYREX itself working", ["WORKING"], "WORKING STATUS WRONG OPEN DETECT FEED COUNT FAIL",
      """SELECT name, title, detail, count(*) OVER () AS total FROM (
           SELECT name, title, detail, severity FROM self_checks WHERE NOT ok
           UNION ALL SELECT 'self', 'VYREX has not looked at itself for five minutes', 'nothing can be said about its own state', 'high'
            WHERE NOT EXISTS (SELECT 1 FROM self_checks WHERE checked_at > now() - interval '5 minutes')) x
         ORDER BY severity <> 'critical', name LIMIT %(limit)s""",
      lambda r: (f"{r['title']}: {r['detail']}", "check", r["name"]),
      "{n} thing(s) are wrong with VYREX itself.", "VYREX looked at itself within the last five minutes and found nothing wrong.", "/self-check",
      (), ("limit",), ("self_checks",)),
    I("in_force", "what is blocked right now", ["BLOCKED"], "BLOCKED HOST USER COUNT OPEN ACTION PROCESS WHO WHEN",
      """SELECT a.id, a.agent_id, a.action_type, a.params, a.origin, a.ends_at, a.completed_at, count(*) OVER () AS total FROM response_actions a
         WHERE a.status = 'completed' AND a.ended_at IS NULL AND (%(host)s::text IS NULL OR a.agent_id = %(host)s)
           AND (a.action_type IN ('ip_block', 'session_pause') AND a.ends_at > now()
             OR a.action_type IN ('network_isolate', 'user_disable') AND NOT EXISTS (SELECT 1 FROM response_actions u
                 WHERE (u.params->>'reverses')::bigint = a.id AND u.status = 'completed'))
         ORDER BY a.completed_at DESC LIMIT %(limit)s""",
      lambda r: (f"{ {'ip_block': 'Address blocked', 'session_pause': 'Session frozen', 'network_isolate': 'Isolated', 'user_disable': 'Account switched off'}[r['action_type']]}: "
                 f"{timed.target_of(r['action_type'], r['params'] or {}) or (r['params'] or {}).get('user') or ''} on {r['agent_id']}, since {when(r['completed_at'])}, "
                 + (f"ends {when(r['ends_at'])}" if r["ends_at"] else "until two people lift it")
                 + (", started by VYREX itself" if r["origin"] in ("engine", "reflex") else ""), "action", r["id"]),
      "{n} measure(s) are in force.", "Nothing is blocked, frozen or isolated right now.", "/defense/in-force", (), ("host", "limit")),
    I("decoys", "were any decoys touched", ["DECOY"], "DECOY TOUCHED AFFECT HOST COUNT WHO WHEN RECENT OPEN STATUS CHANGE",
      """SELECT t.id, t.name, t.state, t.tripped_at, t.tripped_by, t.confirmed_at, count(*) OVER () AS total,
                count(*) FILTER (WHERE t.tripped_at IS NOT NULL) OVER () AS hit FROM honeytokens t
         WHERE (%(host)s::text IS NULL OR t.host_id = %(host)s) ORDER BY t.tripped_at DESC NULLS LAST, t.id LIMIT %(limit)s""",
      lambda r: (f"{r['name']}: " + (f"touched {when(r['tripped_at'])} by {r['tripped_by'] or 'an unknown program'}" if r["tripped_at"]
                 else f"not touched, last confirmed in place {when(r['confirmed_at'])}"), "decoy", r["id"]),
      "{n} decoy(s), the touched ones first.", "No decoy is planted, so none can be touched.", "/defense/decoys", (), ("host", "limit"), ("honeytokens",)),
    I("fix_cve", "how do I fix CVE-2021-44228", ["FIX", "PATCH"], "HOW FIX PATCH VULN CVE HOST RISK OPEN",
      f"""SELECT {F}, f.package_name, COALESCE(f.evidence->'distro'->>'fixed_version', f.evidence->>'fixed_version') AS fixed
          FROM findings f WHERE f.cve_id = %(cve)s AND {OPEN} ORDER BY f.risk_score DESC NULLS LAST, f.id LIMIT %(limit)s""",
      lambda r: finding(r, f": update {r['package_name'] or 'the package'} to {r['fixed']} or later" if r["fixed"]
                        else ": VYREX knows no released fix, so use a workaround or take it off the network"),
      "{cve} is open in {n} finding(s).", "{cve} is not on any host as an open finding.", "/findings", ("cve",)),
    I("hosts", "how many machines do we have", ["HOST", "HOST COUNT"], "HOST COUNT OPEN",
      """SELECT a.host_id, a.os, a.last_seen, count(*) OVER () AS total FROM assets a ORDER BY a.last_seen DESC NULLS LAST, a.host_id LIMIT %(limit)s""",
      lambda r: (f"{r['host_id']} ({r['os'] or 'OS not known'}), last seen {when(r['last_seen'])}", "host", r["host_id"]),
      "{n} machine(s) are in the asset register.", "No machine is known yet.", "/assets", (), ("limit",)),
    I("posture", "how are we doing", ["STATUS", "RISK STATUS", "STATUS SAFE"], "STATUS RISK OPEN SAFE",
      f"""SELECT *, 5 AS total FROM (VALUES
            (1, 'fusion', 'open sign(s) of an attack in the last 7 days', (SELECT count(*) FROM findings f WHERE {ATTACK_SQL} AND {OPEN} AND {WHEN_SQL} > now() - interval '7 days')),
            (2, 'triage', 'open finding(s) known to be exploited', (SELECT count(*) FROM findings f WHERE f.kev AND {OPEN})),
            (3, 'cases', 'open incident(s)', (SELECT count(*) FROM incidents i WHERE i.resolved_at IS NULL AND lower(i.status) NOT IN ('resolved', 'closed'))),
            (4, 'trust', 'containment action(s) waiting for approval', (SELECT count(*) FROM response_actions r WHERE r.status = 'pending_approval')),
            (5, 'duty', 'thing(s) wrong with VYREX itself', (SELECT count(*) FROM self_checks WHERE NOT ok))) x(ord, page, what, n) ORDER BY ord LIMIT %(limit)s""",
      lambda r: (f"{r['n']} {r['what']}", "page", r["page"]), "In five numbers:", "", "/findings", (), (), ("self_checks",)),
    I("why_ranked", "why is CVE-2023-4911 ranked first", ["WHY"], "RANK RISK TOP VULN CVE FIX TOPRISK INFO",
      f"""SELECT {F}, f.kev, f.epss, f.cvss_score, f.exploit_pred_pct, f.runtime_tier, f.exploit_available
          FROM findings f WHERE f.cve_id = %(cve)s AND {OPEN} ORDER BY f.risk_score DESC NULLS LAST LIMIT %(limit)s""",
      lambda r: finding(r, ". Behind the score: " + "; ".join(x for x in (
          "known to be exploited (CISA KEV)" if r["kev"] else "not in CISA KEV",
          f"EPSS {float(r['epss']):.3f}" if r["epss"] is not None else "no EPSS value",
          f"CVSS {float(r['cvss_score']):.1f}" if r["cvss_score"] is not None else "no CVSS score",
          "a public exploit exists" if r["exploit_available"] else "",
          f"on this host: {r['runtime_tier']}" if r["runtime_tier"] else "") if x)),
      "{cve} has {n} open finding(s). These are the inputs to the score.", "{cve} is not on any host as an open finding.",
      "/risk/ranking", ("cve",)),
    I("why_finding", "why is finding 12 ranked high", ["WHY"], "RANK RISK TOP VULN FIX TOPRISK INFO",
      f"""SELECT {F}, f.kev, f.epss, f.cvss_score FROM findings f WHERE f.id = %(finding)s LIMIT %(limit)s""",
      lambda r: finding(r, ". Behind the score: " + ("known to be exploited (CISA KEV)" if r["kev"] else "not in CISA KEV")
                        + (f"; EPSS {float(r['epss']):.3f}" if r["epss"] is not None else "")
                        + (f"; CVSS {float(r['cvss_score']):.1f}" if r["cvss_score"] is not None else "")),
      "These are the inputs to the score of finding {finding}.", "There is no finding {finding}.",
      "/findings", ("finding",), ("severity",)),
    I("hosts_for_cve", "which hosts have CVE-2021-44228", ["HOST", "AFFECT", "COUNT", ""],
      "HOST AFFECT VULN CVE OPEN COUNT RISK",
      f"SELECT {F} FROM findings f WHERE f.cve_id = %(cve)s AND {OPEN} ORDER BY f.risk_score DESC NULLS LAST LIMIT %(limit)s",
      finding, "{cve} is open in {n} finding(s).", "{cve} is not on any host as an open finding.", "/findings", ("cve",)),
    I("cve_info", "how serious is CVE-2021-44228", ["INFO"], "VULN CVE RISK EXPLOITED KEV EXPLOIT",
      """SELECT f.cve_id, max(f.cvss_score) AS cvss, max(f.epss) AS epss, bool_or(COALESCE(f.kev,false)) AS kev,
                bool_or(COALESCE(f.exploit_available,false)) AS poc, count(DISTINCT f.asset_id) AS hosts, 1 AS total
         FROM findings f WHERE f.cve_id = %(cve)s GROUP BY f.cve_id LIMIT %(limit)s""",
      lambda r: (f"CVSS {r['cvss'] if r['cvss'] is not None else 'unknown'}, EPSS {r['epss'] if r['epss'] is not None else 'unknown'}, "
                 f"{'in' if r['kev'] else 'not in'} CISA KEV, {'a' if r['poc'] else 'no'} public exploit known, "
                 f"seen on {r['hosts']} host(s)", "cve", r["cve_id"]),
      "What VYREX holds on {cve}:", "VYREX has never seen {cve} on this site.", "/findings", ("cve",)),
    I("fix_first", "what should I fix first", ["FIX", "TOPRISK", "TOP", "TOP FIX", "RANK", "RISK", "RISK TOP", "TOP FIX RISK"],
      "VULN CVE RISK RANK TOP OPEN NEXT PATCH TOPRISK FIX",
      f"""SELECT {F} FROM findings f WHERE {OPEN} AND f.risk_score IS NOT NULL AND {SEV.format('f')} AND {HOST.format('f')}
          ORDER BY f.risk_score DESC, f.id LIMIT %(limit)s""",
      finding, "Of {n} scored open finding(s), start with these.", "There is no scored open finding.", "/risk/ranking",
      (), ("severity", "host", "limit")),
    I("kev", "which hosts have known exploited vulnerabilities", ["KEV", "EXPLOITED"], "VULN CVE HOST AFFECT OPEN COUNT EXPLOITED KEV RISK",
      f"""SELECT {F}, f.kev_due_date FROM findings f WHERE f.kev AND {OPEN} AND {SEV.format('f')} AND {HOST.format('f')}
          ORDER BY f.risk_score DESC NULLS LAST, f.id LIMIT %(limit)s""",
      finding, "{n} open finding(s) are known to be exploited (CISA KEV).", "No open finding is in the CISA KEV list.", "/findings",
      (), ("severity", "host", "limit")),
    I("public_exploit", "which vulnerabilities have a public exploit", ["EXPLOIT"], "VULN CVE HOST AFFECT OPEN COUNT RISK",
      f"""SELECT {F} FROM findings f WHERE f.exploit_available AND {OPEN} AND {SEV.format('f')} AND {HOST.format('f')}
          ORDER BY f.risk_score DESC NULLS LAST, f.id LIMIT %(limit)s""",
      finding, "{n} open finding(s) have a public exploit.", "No open finding has a known public exploit.", "/findings",
      (), ("severity", "host", "limit")),
    I("likely_next", "what is likely to be exploited next", ["LIKELY", "EXPLOITED NEXT"], "VULN CVE HOST OPEN NEXT EXPLOITED TOP RISK COUNT",
      f"""SELECT {F}, f.exploit_pred_pct FROM findings f WHERE f.exploit_pred_pct >= 0.99 AND {OPEN} AND {HOST.format('f')}
          ORDER BY f.exploit_pred_pct DESC, f.risk_score DESC NULLS LAST, f.id LIMIT %(limit)s""",
      lambda r: finding(r, f", forecast percentile {float(r['exploit_pred_pct']):.4f}"),
      "{n} open finding(s) are in the top 1% of the exploitation forecast.", "No open finding is in the top 1% of the forecast.",
      "/risk/ranking", (), ("host", "limit")),
    I("ghosts", "which hosts still run old code", ["GHOST"], "HOST RUNNING VULN PATCH FIX COUNT AFFECT CVE OPEN NOT",
      f"""SELECT {F}, f.package_name FROM findings f WHERE f.evidence->'runtime'->>'ghost' = 'true' AND {OPEN} AND {HOST.format('f')}
          ORDER BY f.risk_score DESC NULLS LAST, f.id LIMIT %(limit)s""",
      lambda r: finding(r, f". {r['package_name'] or 'The package'} was replaced on disk but the old copy still runs: restart it"),
      "{n} open finding(s) are patched on disk while the old code still runs.", "No process is known to run replaced code.",
      "/findings", (), ("host", "limit")),
    I("overdue", "which patches are overdue", ["OVERDUE", "OVERDUE PATCH", "OVERDUE DEADLINE"], "PATCH VULN DEADLINE HOST FIX COUNT OPEN CVE",
      f"""SELECT {F}, f.patch_by FROM findings f WHERE f.patch_by < now() AND {OPEN} AND {SEV.format('f')} AND {HOST.format('f')}
          ORDER BY f.patch_by, f.id LIMIT %(limit)s""",
      lambda r: finding(r, f", due {str(r['patch_by'])[:10]}"),
      "{n} open finding(s) are past their patch deadline.", "No open finding is past its patch deadline.", "/findings",
      (), ("severity", "host", "limit")),
    I("new_findings", "what new vulnerabilities appeared this week", ["VULN CHANGE", "VULN RECENT", "CHANGE"], "OPEN HOST COUNT RECENT CVE CHANGE",
      f"""SELECT {F}, f.first_seen FROM findings f WHERE f.first_seen > now() - make_interval(secs => %(days)s * 86400)
          AND {SEV.format('f')} AND {HOST.format('f')} ORDER BY f.first_seen DESC, f.id LIMIT %(limit)s""",
      lambda r: finding(r, f", first seen {when(r['first_seen'])}"),
      "{n} finding(s) were first seen in the last {days} day(s).", "No new finding in the last {days} day(s).", "/findings",
      (), ("severity", "host", "limit", "days")),
    I("count_findings", "how many critical vulnerabilities are open", ["VULN", "COUNT VULN", "VULN STATUS"], "OPEN COUNT STATUS CVE RISK HOST",
      f"""SELECT lower(COALESCE(f.severity,'none')) AS severity, count(*) AS n, sum(count(*)) OVER () AS total FROM findings f
          WHERE {OPEN} AND {SEV.format('f')} AND {HOST.format('f')} GROUP BY 1 ORDER BY 2 DESC LIMIT %(limit)s""",
      lambda r: (f"{r['severity']}: {r['n']}", "severity", r["severity"]),
      "{n} open finding(s).", "No open finding matches.", "/findings", (), ("severity", "host")),
    I("blind_spots", "which likely attacks can we not detect", ["BLIND", "NOT DETECT"], "DETECT ATTACK VULN CVE LIKELY EXPLOITED COUNT KEV HOST HOW NOT",
      f"""SELECT f.cve_id, count(DISTINCT f.asset_id) AS hosts, bool_or(COALESCE(f.kev,false)) AS kev, max(f.exploit_pred_pct) AS pct,
                 count(*) OVER () AS total FROM findings f
          WHERE f.cve_id IS NOT NULL AND {OPEN} AND NOT EXISTS (SELECT 1 FROM detection_content d
                WHERE d.cve_id = f.cve_id AND d.deployed AND d.enabled AND d.kind <> 'scanner')
          GROUP BY f.cve_id HAVING bool_or(COALESCE(f.kev,false)) OR max(f.exploit_pred_pct) >= 0.99
          ORDER BY 3 DESC, 4 DESC NULLS LAST, 1 LIMIT %(limit)s""",
      lambda r: (f"{r['cve_id']} on {r['hosts']} host(s), {'known to be exploited' if r['kev'] else 'top 1% of the forecast'}, "
                 "no deployed rule names it", "cve", r["cve_id"]),
      "{n} CVE(s) on our hosts are likely to be exploited and no deployed rule names them.",
      "Every likely CVE on our hosts is named by a deployed rule.", "/blindspots", (), ("limit",), ("detection_content",)),
    I("exposed", "which hosts are exposed to the internet", ["EXPOSED"], "HOST COUNT ACCESS",
      """SELECT a.host_id, a.owner_team, a.environment, count(*) OVER () AS total,
                (SELECT count(*) FROM findings f WHERE f.asset_id = a.host_id AND """ + OPEN + """) AS open
         FROM assets a WHERE a.internet_exposed ORDER BY open DESC, a.host_id LIMIT %(limit)s""",
      lambda r: (f"{r['host_id']} ({r['environment'] or 'environment not set'}, owner {r['owner_team'] or 'not set'}): "
                 f"{r['open']} open finding(s)", "host", r["host_id"]),
      "{n} host(s) are marked as reachable from the internet.", "No host is marked as reachable from the internet.", "/assets",
      (), ("limit",)),
    I("silent", "which hosts stopped reporting", ["SILENT"], "HOST COUNT RECENT WHEN",
      """SELECT a.host_id, a.last_seen, count(*) OVER () AS total FROM assets a
         WHERE a.last_seen IS NULL OR a.last_seen < now() - make_interval(secs => %(days)s * 86400)
            -- an agent that stopped ten minutes ago counts, unless the question names a time
            OR NOT %(days_given)s AND EXISTS (SELECT 1 FROM self_checks c WHERE c.name = 'agent:' || a.host_id AND NOT c.ok)
         ORDER BY a.last_seen DESC NULLS LAST, a.host_id LIMIT %(limit)s""",
      lambda r: (f"{r['host_id']}, last seen {when(r['last_seen'])}", "host", r["host_id"]),
      "{n} host(s) have gone quiet.", "Every host reported in the last {days} day(s) and no agent is silent.", "/assets",
      (), ("limit", "days"), ("self_checks",)),
    I("owner", "who owns web-prod-03", ["OWNER"], "WHO HOST",
      "SELECT a.host_id, a.owner_team, a.business_service, 1 AS total FROM assets a WHERE a.host_id = %(host)s LIMIT %(limit)s",
      lambda r: (f"{r['host_id']}: owner {r['owner_team'] or 'not recorded'}, service {r['business_service'] or 'not recorded'}",
                 "host", r["host_id"]),
      "The asset register says:", "That host is not in the asset register.", "/assets", ("host",)),
    I("host_status", "how is web-prod-03", ["STATUS", "INFO", "RISK", "", "SAFE", "WRONG", "WORKING"], "HOST VULN OPEN STATUS SAFE WRONG WORKING CHANGE",
      """SELECT a.host_id, a.os, a.last_seen, a.internet_exposed, 1 AS total,
                (SELECT count(*) FROM findings f WHERE f.asset_id = a.host_id AND """ + OPEN + """) AS open,
                (SELECT count(*) FROM findings f WHERE f.asset_id = a.host_id AND f.kev AND """ + OPEN + """) AS kev,
                (SELECT count(*) FROM findings f WHERE f.asset_id = a.host_id AND """ + ATTACK_SQL + " AND " + OPEN + """) AS signs,
                (SELECT count(*) FROM compliance_results c WHERE c.asset_id = a.host_id AND c.status = 'fail') AS failed
         FROM assets a WHERE a.host_id = %(host)s LIMIT %(limit)s""",
      lambda r: (f"{r['host_id']} ({r['os'] or 'OS not known'}{', reachable from the internet' if r['internet_exposed'] else ''}): "
                 f"{r['signs']} open sign(s) of an attack, {r['open']} open finding(s), {r['kev']} known to be exploited, {r['failed']} failed control(s), "
                 f"last seen {when(r['last_seen'])}", "host", r["host_id"]),
      "Now:", "That host is not in the asset register.", "/assets", ("host",)),
    I("compliance", "which controls are failing", ["COMPLIANCE", "CONTROL", "FAIL", "FAIL CONTROL", "COMPLIANCE STATUS"],
      "FAIL CONTROL COMPLIANCE STATUS HOST COUNT",
      """SELECT c.rule_id, c.title, count(DISTINCT c.asset_id) AS hosts, count(*) OVER () AS total FROM compliance_results c
         WHERE c.status = 'fail' AND (%(severity)s::text IS NULL OR lower(c.severity) = %(severity)s)
           AND (%(host)s::text IS NULL OR c.asset_id = %(host)s)
         GROUP BY 1, 2 ORDER BY 3 DESC, 1 LIMIT %(limit)s""",
      lambda r: (f"{r['rule_id']} {r['title']}: fails on {r['hosts']} host(s)", "control", r["rule_id"]),
      "{n} control(s) fail on at least one host.", "No control is failing.", "/compliance/results", (), ("severity", "host", "limit")),
    I("incidents", "which incidents are open", ["INCIDENT"], "OPEN COUNT STATUS UNASSIGNED OVERDUE DEADLINE TOP",
      """SELECT i.id, i.title, i.severity, i.status, i.assignee, i.sla_due, count(*) OVER () AS total FROM incidents i
         WHERE i.resolved_at IS NULL AND lower(i.status) NOT IN ('resolved','closed')
           AND (%(severity)s::text IS NULL OR lower(i.severity) = %(severity)s)
           AND (NOT %(c_UNASSIGNED)s OR COALESCE(i.assignee,'') = '')
           AND (NOT %(c_OVERDUE)s OR i.sla_due < now())
         ORDER BY i.sla_due NULLS LAST, i.id LIMIT %(limit)s""",
      lambda r: (f"#{r['id']} {r['title']} ({r['severity'] or 'no severity'}, {r['status']}, "
                 f"{'assigned to ' + r['assignee'] if r['assignee'] else 'nobody assigned'}, due {when(r['sla_due'])})", "incident", r["id"]),
      "{n} open incident(s) match.", "No open incident matches.", "/incidents", (), ("severity", "limit")),
    I("pending_actions", "what is waiting for approval", ["PENDING", "PENDING ACTION", "PENDING APPROVED"], "ACTION APPROVED APPROVE COUNT OPEN APPROVER HOST",
      """SELECT r.id, r.action_type, r.agent_id, r.requested_by, r.created_at, r.approvals, count(*) OVER () AS total
         FROM response_actions r WHERE r.status = 'pending_approval' AND (%(host)s::text IS NULL OR r.agent_id = %(host)s) ORDER BY r.created_at LIMIT %(limit)s""",
      lambda r: (f"#{r['id']} {r['action_type']} on {r['agent_id']}, asked by {r['requested_by']} at {when(r['created_at'])}, "
                 f"{len(r['approvals'] or [])} approval(s) so far", "action", r["id"]),
      "{n} containment action(s) wait for approval.", "Nothing waits for approval.", "/actions", (), ("host", "limit")),
    I("who_approved", "who approved action 12", ["APPROVED", "REJECTED", "WHO ACTION", "STATUS"], "WHO WHEN ACTION APPROVED REJECTED STATUS",
      """SELECT seq, event, actor, created_at, count(*) OVER () AS total FROM action_audit
         WHERE action_id = %(action)s ORDER BY seq LIMIT %(limit)s""",
      lambda r: (f"{when(r['created_at'])}: {r['event']} by {r['actor'] or 'the system'}", "audit", r["seq"]),
      "The audit chain has {n} record(s) for action {action}.", "The audit chain has no record for action {action}.",
      "/response/audit/events", ("action",)),
    I("approvers", "who can approve containment", ["CANAPPROVE", "APPROVER", "WHO APPROVE"], "WHO ACTION USER ROLE COUNT APPROVE",
      """SELECT username, role, totp_enabled, count(*) OVER () AS total FROM users WHERE role = 'approver' AND disabled_at IS NULL ORDER BY 1 LIMIT %(limit)s""",
      lambda r: (f"{r['username']} ({'second factor on' if r['totp_enabled'] else 'no second factor'})", "user", r["username"]),
      "{n} account(s) may approve containment. Two different people must.", "No account has the approver role.", "/users", (), ("limit",)),
    I("accepted", "which risks did we accept", ["ACCEPTED"], "RISK VULN WHO WHEN COUNT CVE HOST",
      f"""SELECT {F}, f.triaged_by, f.risk_accepted_until FROM findings f WHERE f.triage_status = 'risk_accepted' AND {HOST.format('f')}
          ORDER BY f.risk_accepted_until NULLS LAST, f.id LIMIT %(limit)s""",
      lambda r: finding(r, f", accepted by {r['triaged_by'] or 'not recorded'} until {str(r['risk_accepted_until'] or 'no end date')[:10]}"),
      "{n} finding(s) have an accepted risk.", "No risk is accepted.", "/findings", (), ("host", "limit")),
    I("feeds", "how old is our threat intelligence", ["FEED", "FEED AGE", "AGE"], "AGE RECENT STATUS WHEN VULN",
      """SELECT feed, rows, mode, round((extract(epoch FROM now() - COALESCE((to_jsonb(l) ->> 'as_of')::timestamptz, l.synced_at)) / 86400)::numeric, 1) AS age, count(*) OVER () AS total
         FROM feed_sync_log l ORDER BY COALESCE((to_jsonb(l) ->> 'as_of')::timestamptz, l.synced_at) NULLS FIRST, feed LIMIT %(limit)s""",
      lambda r: (f"{r['feed']}: " + ("only samples" if r["mode"] == "seed" else f"{r['age'] if r['age'] is not None else 'unknown'} day(s) old") + f", {r['rows']} row(s)", "feed", r["feed"]),
      "{n} feed(s), oldest first.", "No feed has been imported yet.", "/intel/freshness", (), ("limit",), ("feed_sync_log",)),
    I("investigations", "what did the last investigation conclude", ["INVESTIGATION"], "RECENT STATUS COUNT VULN TOP",
      """SELECT i.investigation_id, i.subject_type, i.subject_id, i.status, r.recommended_disposition, i.created_at, count(*) OVER () AS total
         FROM investigations i LEFT JOIN triage_reports r USING (investigation_id)
         WHERE (%(finding)s::bigint IS NULL OR (i.subject_type = 'finding' AND i.subject_id = %(finding)s))
           AND (%(incident)s::bigint IS NULL OR (i.subject_type = 'incident' AND i.subject_id = %(incident)s))
         ORDER BY i.created_at DESC LIMIT %(limit)s""",
      lambda r: (f"{r['subject_type']} {r['subject_id']}: {r['recommended_disposition'] or 'no verdict'} ({r['status']}, {when(r['created_at'])})",
                 "investigation", r["investigation_id"]),
      "{n} investigation(s), newest first.", "No investigation matches.", "/investigations", (), ("finding", "incident", "limit")),
)
# Whoever asks "who is silent" means now, not this week.
INTENTS = tuple(replace(i, days=1) if i.name == "silent" else i for i in INTENTS)
