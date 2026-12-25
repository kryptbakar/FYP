"""D6: the console may only show a decoy an agent has confirmed, and a touch must say who."""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import decoys
import pytest

T = datetime(2026, 12, 25, tzinfo=timezone.utc)


def ev(minute, action, **p):
    return {"host_id": "h1", "ingested_at": T + timedelta(minutes=minute), "payload": {"action": action, "path": "/x", "decoy_kind": "aws", **p}}


def test_the_latest_confirmation_and_touch_are_kept():
    d = decoys.summarise([ev(0, "decoy_armed", reads_watched=False), ev(5, "decoy_armed", reads_watched=True),
                          ev(7, "decoy_touched", operation="file_read", exe="/usr/bin/cat", user="deploy")])[("h1", "/x")]
    assert d["confirmed"] == T + timedelta(minutes=5) and d["reads"] is True
    assert d["touched"] == T + timedelta(minutes=7) and d["by"] == "/usr/bin/cat as deploy"


def test_a_touch_seen_without_the_kernel_stream_does_not_name_a_program():
    d = decoys.summarise([ev(1, "decoy_touched", change="deleted")])[("h1", "/x")]
    assert d["by"] == "file deleted, program not seen" and d["confirmed"] is None


def test_the_periodic_check_does_not_hide_the_program_the_kernel_named():
    """Seen on Docker, 2026-12-25: both reports of one write arrive, the nameless one last."""
    named, nameless = ev(1, "decoy_touched", operation="file_write", exe="/usr/bin/dash", user="root"), ev(2, "decoy_touched", change="modified")
    for order in ([named, nameless], [ev(1, "decoy_touched", change="modified"), ev(2, "decoy_touched", exe="/usr/bin/dash", user="root")]):
        assert decoys.summarise(order)[("h1", "/x")]["by"] == "/usr/bin/dash as root"
    later = decoys.summarise([named, ev(60, "decoy_touched", change="deleted")])[("h1", "/x")]
    assert later["by"] == "file deleted, program not seen"      # another touch, an hour later


@pytest.mark.skipif(not os.getenv("INTEL_TEST_DSN"), reason="needs a throwaway Postgres (INTEL_TEST_DSN)")
def test_the_table_follows_the_agents_and_a_rearm_is_respected():
    import db
    from psycopg.types.json import Jsonb
    pg = db.connect(os.environ["INTEL_TEST_DSN"])
    with pg.cursor() as c:
        c.execute("CREATE TEMP TABLE telemetry_raw (host_id text, kind text, payload jsonb, ingested_at timestamptz)")
        c.execute("CREATE TEMP TABLE honeytokens (id bigserial, name text NOT NULL UNIQUE, kind text NOT NULL, location text, state text "
                  "DEFAULT 'armed', tripped_at timestamptz, tripped_by text, host_id text, path text, confirmed_at timestamptz, "
                  "reads_watched boolean, rearmed_at timestamptz)")

    def send(minutes_ago, action, **p):
        with pg.cursor() as c:
            c.execute("INSERT INTO telemetry_raw VALUES ('h','audit_event',%s,now() - make_interval(mins => %s))",
                      (Jsonb({"action": action, "path": "/x", "decoy_kind": "aws", **p}), minutes_ago))

    def state():
        with pg.cursor() as c:
            c.execute("SELECT state, tripped_by, reads_watched FROM honeytokens")
            return [tuple(r.values()) for r in c.fetchall()]
    try:
        with pg.cursor() as c:
            c.execute("CREATE TABLE IF NOT EXISTS public.honeytokens (id int)")
        send(30, "decoy_armed", reads_watched=True)
        decoys.run(pg, pg)
        assert state() == [("armed", None, True)]
        send(20, "decoy_touched", exe="/bin/cat")
        assert decoys.run(pg, pg) == 1 and state() == [("tripped", "/bin/cat", True)]
        with pg.cursor() as c:
            c.execute("UPDATE honeytokens SET state='armed', tripped_at=NULL, tripped_by=NULL, rearmed_at=now() - interval '10 min'")
        decoys.run(pg, pg)
        assert state() == [("armed", None, True)]          # the old touch does not trip it again
        send(1, "decoy_touched", exe="/bin/tar")
        decoys.run(pg, pg)
        assert state() == [("tripped", "/bin/tar", True)]
    finally:
        pg.close()
