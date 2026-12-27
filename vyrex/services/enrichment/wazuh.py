"""The CIS checks of a Wazuh manager, as results and as a second opinion.

The bridge has stored them since Phase C and nothing ever read them. Now:

- every check is a line on the Compliance page, with the same hash-chained evidence as our own;
- where it asks what one of our own rules asks, there is still ONE line: ours if we could answer,
  Wazuh's if we could not;
- where Wazuh and the agent both say that auditd, a firewall or automatic updates are missing, the
  finding is seen by two tools and scores higher. The other failed checks do not become findings:
  a CIS policy has about 190 of them, and they would bury the queue.

Matched by what the title asks, never by the CIS number: 4.1.1 is auditd in one benchmark and
something else in the next.
"""
from __future__ import annotations

import re

import compliance
from domains import _finding

STATUS = {"passed": compliance.PASS, "failed": compliance.FAIL, "not applicable": compliance.NA}

# our rule -> what a title must say to ask the same, and the finding it corroborates
SAME = (
    ("CIS-4.1.1", re.compile(r"\bauditd (is|packages are) installed", re.I), "sys.auditd_missing", "Audit daemon (auditd) not installed", "MEDIUM"),
    ("CIS-3.5.1", re.compile(r"\b(host|single) firewall\b.*\b(installed|in use|utility)|\b(ufw|nftables|iptables packages) (is|are) installed", re.I),
     "sys.no_firewall", "No host firewall package installed", "MEDIUM"),
    ("CIS-1.9", re.compile(r"\bautomatic\b.*\bupdates?\b|\bunattended-upgrades\b", re.I), "sys.no_auto_updates", "Automatic security updates (unattended-upgrades) not installed", "LOW"),
    ("CIS-1.3.1", re.compile(r"\bapparmor is installed", re.I), None, "", ""),
    ("CIS-2.3.1", re.compile(r"\btime synchronization is in use|\bsingle time synchronization daemon", re.I), None, "", ""),
    ("CIS-5.2.7", re.compile(r"\bPermitRootLogin\b|\bssh root login is disabled", re.I), None, "", ""),
    ("CIS-5.2.9", re.compile(r"\bPermitEmptyPasswords\b", re.I), None, "", ""),
    ("CIS-5.4.1", re.compile(r"\bpassword expiration is 365 days or less", re.I), None, "", ""),
    ("CIS-6.1.1", re.compile(r"\bpermissions on /etc/passwd are\b", re.I), None, "", ""),
    ("CIS-6.1.5", re.compile(r"\bpermissions on /etc/shadow are\b", re.I), None, "", ""),
)


def checks_for(ts, host_id: str, window: str = "2 days") -> list[dict]:
    """The newest answer to every check of this host. The bridge repeats unchanged ones every six hours."""
    with ts.cursor() as cur:
        cur.execute("""SELECT DISTINCT ON (payload->>'policy_id', payload->>'check_id') payload FROM telemetry_raw
                        WHERE host_id = %s AND kind = 'scan_finding' AND payload->>'scan_type' = 'cis_sca' AND ingested_at > now() - %s::interval
                        ORDER BY payload->>'policy_id', payload->>'check_id', ingested_at DESC""", (host_id, window))
        return [r[0] for r in cur.fetchall()]


def _same(title: str) -> tuple | None:
    return next((s for s in SAME if s[1].search(title)), None)


def assess(host_id: str, checks: list[dict], own: list[dict]) -> tuple[list[dict], list[dict]]:
    """(results, findings): `own` with Wazuh's answers put in where ours are missing, then the rest."""
    results = {r["rule_id"]: r for r in own}
    findings: dict[str, dict] = {}
    for c in checks:
        status, title = STATUS.get(str(c.get("result")).lower()), str(c.get("title") or "").strip()
        if status is None or not title:
            continue
        cis = c.get("cis") or []
        evidence = {"source": "wazuh", "policy": c.get("policy_id"), "check": c.get("check_id"), "result": c.get("result")}
        benchmark = f"Wazuh {c.get('policy') or c.get('policy_id')}" + (f" §{cis[0]}" if cis else "")
        same = _same(title)
        if same:
            rule, _, finding, words, severity = same
            mine = results.get(rule)
            if mine and mine["status"] == compliance.NA and status != compliance.NA:
                results[rule] = {**mine, "status": status, "rationale": f"Wazuh: {title}: {c.get('result')}", "evidence": evidence}
            elif mine and mine["evidence"].get("source") == "wazuh" and status == compliance.FAIL:
                results[rule] = {**mine, "status": status, "rationale": f"Wazuh: {title}: {c.get('result')}", "evidence": evidence}
            if finding and status == compliance.FAIL:
                findings[finding] = _finding(host_id, "system", finding, title=words, severity=severity, source_tool="wazuh", raw_ref=str(c.get("check_id")),
                                             description=f"Wazuh's check says: {title}. {c.get('rationale') or ''}".strip(), evidence=evidence)
            continue
        rule = f"WZ-{c.get('policy_id')}-{c.get('check_id')}"
        results[rule] = {"rule_id": rule, "benchmark": benchmark, "title": title, "severity": None, "status": status,
                         "rationale": str(c.get("rationale") or "")[:1000], "remediation": str(c.get("remediation") or "")[:1000], "evidence": evidence}
    return list(results.values()), list(findings.values())


def close_passed(pg, host_id: str, still: list[dict], run_id: str) -> int:
    """Close the second opinions Wazuh no longer holds. Never a status a person set."""
    with pg.cursor() as cur:
        cur.execute("""UPDATE findings SET triage_status = 'resolved', evidence = coalesce(evidence, '{}'::jsonb) || jsonb_build_object('auto_resolved',
                              jsonb_build_object('run_id', %s::text, 'at', now(), 'why', 'the Wazuh check passes now'))
                        WHERE asset_id = %s AND source_tool = 'wazuh' AND domain = 'system' AND rule_id = ANY(%s) AND coalesce(triage_status, 'open') = 'open'
                          AND NOT (fingerprint = ANY(%s::text[]))""",
                    (run_id, host_id, [s[2] for s in SAME if s[2]], [f["fingerprint"] for f in still]))
        return cur.rowcount
