#!/usr/bin/env python3
"""How would this Sigma rule have behaved on our own telemetry? Ask before deploying it.

    python backtest.py RULE.yml [--days 7] [--max-per-day 5]

In the stack:  docker compose -f docker-compose.yml -f docker-compose.tools.yml run --rm -T \\
                 --entrypoint python intel-enricher backtest.py - < RULE.yml

It reads the stored events once through the same matcher the detector uses, and writes nothing.
Exit code: 0 at most --max-per-day findings a day, 1 more than that, 2 the rule cannot run here.
Silence is not proof that the rule works: it only means nothing in the stored days matched.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter

import sigma_eval as se
import sigma_pipeline as sp
import yaml


def rule_of(text: str) -> dict:
    """The rule as the detector would load it. Raises ValueError when it cannot run."""
    test, kinds, why = se.compile_rule(text)
    if test is None:
        raise ValueError(why)
    meta = yaml.safe_load(text)
    domain, subject = sp.domain_and_subject(meta)
    return {"file": "backtest", "test": test, "kinds": kinds, "meta": meta, "domain": domain, "subject": subject,
            "source": "vyrex", "rid": "sigma.backtest"}


def replay(rule: dict, rows) -> dict:
    """`rows`: (event_id, kind, host_id, collected_at, ingested_at, payload), oldest first."""
    det, read, days, hosts, hits = se.Detector((rule,)), 0, set(), Counter(), 0
    per_day: Counter = Counter()
    seen: set[tuple] = set()
    subjects: Counter = Counter()
    for event_id, kind, host, collected, ingested, payload in rows:
        read += 1
        days.add(collected.date())
        if not det.feed(event_id, kind, host, collected, ingested, payload or {}):
            continue
        hits += 1
        hosts[host] += 1
        for key in det.changed:                      # the group this event fell in
            subjects[key[2]] += 1
            if (key, collected.date()) not in seen:
                seen.add((key, collected.date()))
                per_day[collected.date()] += 1       # a finding an analyst would see that day
        det.changed.clear()
    clusters = len(det.correlations())
    return {"events_read": read, "days_with_data": len(days), "events_matched": hits,
            "findings": len(det.groups) + clusters, "from_correlation": clusters,
            "findings_per_day": round(sum(per_day.values()) / len(days), 2) if days else None,
            "worst_day": max(per_day.values(), default=0), "hosts": dict(hosts.most_common(10)),
            "examples": [{"what": str(s)[:200], "events": n} for s, n in subjects.most_common(10)]}


def stored(dsn: str, days: int, kinds: set[str] | None):
    import psycopg
    with psycopg.connect(dsn, options="-c default_transaction_read_only=on") as c, c.cursor("backtest") as cur:
        cur.itersize = 5000
        cur.execute("SELECT event_id, kind, host_id, collected_at, ingested_at, payload FROM telemetry_raw "
                    "WHERE ingested_at > now() - make_interval(days => %s) AND (%s::text[] IS NULL OR kind = ANY(%s)) "
                    "ORDER BY ingested_at", (days, None if kinds is None else sorted(kinds), None if kinds is None else sorted(kinds)))
        yield from cur


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rule", help="a Sigma rule file, or - for standard input")
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--max-per-day", type=float, default=5)
    a = ap.parse_args(argv)
    try:
        rule = rule_of(sys.stdin.read() if a.rule == "-" else open(a.rule, encoding="utf-8").read())
    except (ValueError, yaml.YAMLError, AttributeError) as e:
        print(f"cannot run here: {e}")
        return 2
    import main as service                           # same store and settings as the detector
    kinds = rule["kinds"]
    if kinds and "fim_event" in kinds:
        kinds = kinds | {"audit_event"}              # the detector drops a file event the kernel already reported
    out = replay(rule, stored(service.ts_dsn(), a.days, kinds))
    print(json.dumps(out, indent=1, default=str))
    if not out["events_read"]:
        print("no stored events of the kinds this rule reads: nothing can be said")
        return 2
    return 0 if (out["findings_per_day"] or 0) <= a.max_per_day else 1


if __name__ == "__main__":
    sys.exit(main())
