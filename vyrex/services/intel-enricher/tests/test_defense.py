"""What the engine is given: password guessing per address, drill markers, and who did it."""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone

import defense
import pytest
import sigma_eval

T = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)


def row(**kw):
    return {"host_id": "h", "ip": "10.0.0.66", "connections": 9, "accounts": ["root", None, "admin"], "first": T, "last": T + timedelta(minutes=2),
            "ingested": T, "agent_id": "a", "got_in": None} | kw


def test_a_guessing_finding_names_the_address_and_nothing_it_does_not_know():
    f = defense.guessing_finding(row())
    ev = f["evidence"]
    assert (f["severity"], ev["remote_ip"], ev["accounts"], ev["got_in"], ev["agent_id"]) == ("HIGH", "10.0.0.66", ["root", "admin"], False, "a") and "actor" not in ev


def test_getting_in_makes_it_critical_and_names_the_session():
    login = {"at": (T + timedelta(minutes=3)).isoformat(), "session": 7, "login_user": "eve", "remote_ip": "10.0.0.66"}
    f = defense.guessing_finding(row(got_in=login))
    assert f["severity"] == "CRITICAL" and f["evidence"]["actor"] == {"session": 7, "login_user": "eve", "login_ip": "10.0.0.66"}
    assert f["evidence"]["last_event_at"] == (T + timedelta(minutes=3)).isoformat()
    # Someone who had logged in properly before the guessing began did not get in by guessing.
    before = defense.guessing_finding(row(got_in=login | {"at": (T - timedelta(seconds=1)).isoformat()}))
    assert before["severity"] == "HIGH" and "actor" not in before["evidence"]
    # The same finding either way: it is raised, not repeated.
    assert f["fingerprint"] == before["fingerprint"]


def test_the_actor_holds_only_what_the_event_said():
    assert sigma_eval.actor({"pid": 5, "exe": "", "session": 7, "login_ip": None, "cmdline": "x"}) == {"pid": 5, "session": 7}


@pytest.mark.skipif(not os.getenv("INTEL_TEST_DSN"), reason="needs a throwaway Postgres (INTEL_TEST_DSN)")
def test_over_a_database():
    import db
    from psycopg.types.json import Jsonb
    pg = db.connect(os.environ["INTEL_TEST_DSN"])
    try:
        with pg.cursor() as c:                                  # temporary: they hide the real ones, and go with the connection
            c.execute("CREATE TEMP TABLE assets (host_id text PRIMARY KEY, hostname text, last_seen timestamptz)")
            c.execute("CREATE TEMP TABLE findings (id bigserial PRIMARY KEY, asset_id text, domain text NOT NULL, rule_id text, title text, description text, "
                      "severity text, cve_id text, port int, proto text, evidence jsonb, first_seen timestamptz DEFAULT now(), last_seen timestamptz, "
                      "fingerprint text UNIQUE, source_tool text, raw_ref text, dedup_key text, observable_key text, triage_status text DEFAULT 'open')")
        db.ensure(pg)
        host = f"guess-{uuid.uuid4().hex[:6]}"
        with pg.cursor() as c:
            c.execute(defense.DDL)
            c.execute("CREATE TEMP TABLE telemetry_raw (event_id uuid, kind text, host_id text, agent_id text, collected_at timestamptz, ingested_at timestamptz, payload jsonb)")

            def send(ip, n, minutes_ago=1, start=0, **p):
                for i in range(n):
                    c.execute("INSERT INTO telemetry_raw VALUES (gen_random_uuid(), 'audit_event', %s, 'a', now() - make_interval(mins => %s), now() - make_interval(mins => %s), %s)",
                              (host, minutes_ago, minutes_ago, Jsonb({"type": "USER_AUTH", "success": "false", "remote_ip": ip, "account": "root", "pid": start + i} | p)))
            send("10.0.0.1", 9)                                 # guesses
            send("10.0.0.2", 7)                                 # a few slips
            send("10.0.0.3", 30, start=500, pid=500)            # many tries on one connection: sshd ends those itself
            send("10.0.0.4", 9, minutes_ago=30)                 # long ago
            send("10.0.0.5", 9, start=900)
            send("10.0.0.5", 1, minutes_ago=0, start=950, type="USER_LOGIN", success="true", session=12, login_user="eve")
            c.execute("INSERT INTO telemetry_raw VALUES (gen_random_uuid(), 'audit_event', %s, 'a', now(), now(), %s)",
                      (host, Jsonb({"action": "defense_drill", "drill_id": 4, "remote_ip": "192.0.2.4"})))

            def found():
                c.execute("SELECT rule_id, severity, triage_status, evidence->>'remote_ip' AS ip, evidence->'actor'->'session' AS session FROM findings WHERE asset_id = %s ORDER BY 4", (host,))
                return [tuple(r.values()) for r in c.fetchall()]
            assert defense.run(pg, pg) == 2
            want = [("auth.password_guessing", "HIGH", "open", "10.0.0.1", None), ("auth.password_guessing", "CRITICAL", "open", "10.0.0.5", 12),
                    ("vyrex.drill", "INFO", "resolved", "192.0.2.4", None)]
            assert found() == want
            c.execute("SELECT evidence->'connections' AS n, evidence->'accounts' AS who FROM findings WHERE asset_id = %s AND evidence->>'remote_ip' = '10.0.0.1'", (host,))
            assert tuple(c.fetchone().values()) == (9, ["root"])
            defense.run(pg, pg)
            assert found() == want                              # looking again adds nothing
            defense.publish_rules(pg)
            c.execute("SELECT count(*) AS n, count(technique) AS t FROM sensor_rules")
            n = c.fetchone()
            assert n["n"] == len(sigma_eval.load_rules()[0]) + 1 and n["t"] > 50
            defense.beat(pg, {"every_s": 5})
            defense.beat(pg, {"every_s": 7})
            c.execute("SELECT detail->>'every_s' AS s, now() - at < interval '5 seconds' AS fresh FROM heartbeats WHERE name = 'detection'")
            assert tuple(c.fetchone().values()) == ("7", True)
    finally:
        pg.close()
