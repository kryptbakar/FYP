"""ATT&CK mapping: tag findings with the MITRE ATT&CK technique, from a table that ships here.

A detector names its own technique (Sigma rules, sensors). This fills in the rest. The `attack`
feature also feeds the Phase-F Fusion model.

A hole in a package is tagged with the way it could be used, read from its CVSS vector. Until
2026-12-27 every CVE got T1190 "Exploit Public-Facing Application", a flaw in `mount` that needs a
local user included.
"""
from __future__ import annotations

import logging

import db

log = logging.getLogger("intel.attack")

# Applied in order; tag_attack only sets findings where attack IS NULL, so first match wins.
# (SQL predicate over the findings row, ATT&CK technique id, human name)
MAPPINGS = [
    ("(source_tool IN ('misp', 'watchlist') AND domain='network') OR rule_id LIKE 'net.suspicious_egress%'", "T1071.001", "Application Layer Protocol: Web (C2)"),
    ("cve_id IS NOT NULL AND source_tool='nuclei'",                  "T1190",     "Exploit Public-Facing Application"),      # found from outside
    ("rule_id LIKE 'net.exposed%'",                                  "T1133",     "External Remote Services"),
    ("rule_id LIKE 'sys.insecure_service%'",                         "T1021",     "Remote Services"),
    ("source_tool='falco'",                                          "T1059",     "Command and Scripting Interpreter"),
    ("rule_id LIKE 'sys.%'",                                         "T1562",     "Impair Defenses (hardening gap)"),
]


# How an attacker reaches the flaw: over the network without help, with the help of a user who opens
# something, from the neighbouring network, or from an account on the machine.
BY_VECTOR = [("%AV:N%", "%UI:R%", "T1203"), ("%AV:N%", "%UI:P%", "T1203"), ("%AV:N%", "%UI:A%", "T1203"), ("%AV:N%", "%", "T1190"),
             ("%AV:A%", "%", "T1210"), ("%AV:L%", "%", "T1068"), ("%AV:P%", "%", "T1068")]


def by_vector(pg) -> int:
    case = " ".join("WHEN n.cvss_vector LIKE %s AND n.cvss_vector LIKE %s THEN %s" for _ in BY_VECTOR)
    with pg.cursor() as cur:
        cur.execute("SELECT to_regclass('public.nvd_cve') AS t")
        if not cur.fetchone()["t"]:
            return 0
        cur.execute(f"""UPDATE findings f SET attack = t.technique
              FROM (SELECT f2.id, CASE {case} END AS technique FROM findings f2 JOIN nvd_cve n ON n.cve_id = f2.cve_id
                     WHERE f2.domain = 'application' AND n.cvss_vector IS NOT NULL
                       AND COALESCE(f2.source_tool, 'agent') NOT IN ('nuclei', 'sigma', 'suricata', 'falco', 'misp', 'watchlist')) t
             WHERE f.id = t.id AND t.technique IS NOT NULL AND f.attack IS DISTINCT FROM t.technique""", [x for row in BY_VECTOR for x in row])
        return cur.rowcount


def run(pg) -> int:
    tagged = by_vector(pg)
    for predicate, tech, _name in MAPPINGS:
        tagged += db.tag_attack(pg, predicate, {}, tech)
    log.info("attack: tagged %d finding(s) with ATT&CK techniques", tagged)
    return tagged
