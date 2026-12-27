"""Which open findings need a person now, and why. One definition, used by the alerts, the cases,
the playbooks and the reports.

It does not rest on the composite score alone. That score ranks the whole estate, and nearly
everything it ranks lands below 60, so "alert at 80" was a rule that could not fire: an attack
seen on a host, or a hole that criminals are using today, raised nothing.
"""
from __future__ import annotations

CLOSED = ("false_positive", "risk_accepted", "mitigated", "resolved")
OPEN_SQL = "COALESCE(f.triage_status, 'open') NOT IN ('false_positive', 'risk_accepted', 'mitigated', 'resolved')"

# Something happened, as opposed to a weakness that is there. A fire drill is neither.
ATTACK_SQL = ("((f.source_tool IN ('sigma', 'misp', 'watchlist', 'falco', 'suricata') OR starts_with(f.rule_id, 'auth.') "
              "OR starts_with(f.rule_id, 'dev.') OR starts_with(f.rule_id, 'net.suspicious_egress')) "
              "AND f.rule_id IS DISTINCT FROM 'vyrex.drill')")

# When it last happened: the event's own time where the detector recorded it.
WHEN_SQL = "COALESCE((f.evidence->>'last_event_at')::timestamptz, f.last_seen, f.first_seen)"

SEVERITIES = ("info", "low", "medium", "high", "critical")
RANK_SQL = "COALESCE(array_position(ARRAY['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'], upper(f.severity)), 1)"

CRITICAL_SCORE = 80.0
# attack_seen: a detector saw something serious happen in the last day.
# critical_finding: the composite score is critical.
# known_exploited: a critical hole that is on CISA's list of holes attackers really use.
WHY_SQL = f"""CASE
    WHEN {ATTACK_SQL} AND upper(f.severity) IN ('HIGH', 'CRITICAL') AND {WHEN_SQL} > now() - interval '24 hours' THEN 'attack_seen'
    WHEN f.risk_score >= {CRITICAL_SCORE} THEN 'critical_finding'
    WHEN f.kev AND upper(f.severity) = 'CRITICAL' THEN 'known_exploited' END"""

# How serious one finding is, for telling people. Something that HAPPENED has the severity its
# detector gave it. A weakness that is merely THERE has its place in the risk order (ml/scoring.py:
# 80, 60, 40, 20): "high" from a scanner alone says how bad a hole is, not how bad it is here.
LEVEL_SQL = f"""CASE
    WHEN {ATTACK_SQL} THEN CASE WHEN upper(f.severity) IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW') THEN lower(f.severity) ELSE 'info' END
    WHEN f.kev AND upper(f.severity) = 'CRITICAL' THEN 'critical'
    WHEN f.risk_score >= 80 THEN 'critical' WHEN f.risk_score >= 60 THEN 'high'
    WHEN f.risk_score >= 40 THEN 'medium' WHEN f.risk_score >= 20 THEN 'low' ELSE 'info' END"""

# The same, for people: what each level means and how loudly it is said (docs/SLACK.md, the console's Slack panel).
LEVELS = (
    {"level": "critical", "means": "Somebody has to act now: a detector saw a critical attack, a critical hole that criminals use today is open, or the risk score is 80 or more.",
     "told": "At once, in its own message, and everybody in the channel is notified. If nobody takes it, VYREX asks again after 15 and 60 minutes."},
    {"level": "high", "means": "It has to be looked at today: a detector saw a serious sign of an attack, the AI analyst says escalate, a case is past its time, or a part of VYREX has failed.",
     "told": "At once, in its own message, without notifying everybody."},
    {"level": "medium", "means": "Worth a look, no hurry: a weaker sign that is not part of a case, or a weakness with a risk score from 40 to 79.",
     "told": "Collected: one message an hour at most, with a line for each."},
    {"level": "low", "means": "Good to know: a faint sign, or a weakness with a risk score from 20 to 39.",
     "told": "Only counted, once a day, in the morning message."},
)


def rank(severity: str | None) -> int:
    s = (severity or "").lower()
    return SEVERITIES.index(s) if s in SEVERITIES else 0


def plain(title: str | None) -> str:
    """A rule's title without the tool's prefix and the matched text: 'Sigma: New Cron File Created
    [/etc/crontab]' -> 'New Cron File Created'."""
    t = (title or "").removeprefix("Sigma: ")
    for cut in (" [", " ("):
        t = t.split(cut, 1)[0]
    return t.strip() or "unnamed finding"
