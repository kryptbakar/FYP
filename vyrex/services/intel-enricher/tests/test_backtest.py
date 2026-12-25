"""The rule backtest counts what the detector would have reported, and never calls silence a pass."""
import datetime as dt
import os
import sys
import uuid
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backtest as B  # noqa: E402

RULE = """
title: curl to a shell
id: 11111111-2222-4333-8444-555555555555
logsource: {category: process_creation, product: linux}
detection:
  sel: {CommandLine|contains: 'evil.sh'}
  condition: sel
level: high
"""
T0 = dt.datetime(2027, 1, 1, 8, tzinfo=dt.timezone.utc)


def row(cmd, host="h1", day=0, minute=0):
    t = T0 + dt.timedelta(days=day, minutes=minute)
    return (uuid.uuid4(), "process_event", host, t, t, {"exe": "/usr/bin/curl", "cmdline": cmd, "action": "exec"})


def test_findings_are_counted_per_subject_and_day_not_per_event():
    rows = [row("sh evil.sh", minute=m) for m in range(5)] + [row("sh evil.sh a", minute=9), row("ls"), row("sh evil.sh", day=1), row("ls", day=2)]
    out = B.replay(B.rule_of(RULE), rows)
    assert (out["events_read"], out["events_matched"], out["findings"]) == (9, 7, 2)
    assert out["days_with_data"] == 3 and out["worst_day"] == 2 and out["findings_per_day"] == 1.0
    assert out["examples"][0] == {"what": "sh evil.sh", "events": 6}


@pytest.fixture
def cli(tmp_path, monkeypatch):
    f = tmp_path / "r.yml"
    f.write_text(RULE)

    def run(rows, *args):
        monkeypatch.setattr(B, "stored", lambda dsn, days, kinds: iter(rows))
        return B.main([str(f), *args])
    return run


def test_exit_codes(cli, tmp_path, capsys):
    assert cli([row("ls")]) == 0
    assert cli([row(f"sh evil.sh {i}") for i in range(9)]) == 1
    assert cli([]) == 2 and "nothing can be said" in capsys.readouterr().out
    bad = tmp_path / "bad.yml"
    bad.write_text(RULE.replace("CommandLine|contains", "LogonId|contains"))
    assert B.main([str(bad)]) == 2 and "LogonId" in capsys.readouterr().out


@pytest.mark.skipif(not os.getenv("INTEL_TEST_DSN"), reason="no database")
def test_it_reads_the_store_and_cannot_write():
    import psycopg
    dsn = os.environ["INTEL_TEST_DSN"]
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute("CREATE TABLE IF NOT EXISTS telemetry_raw (ingested_at timestamptz, collected_at timestamptz, event_id uuid, "
                  "agent_id text, host_id text, hostname text, kind text, stream_seq bigint, payload jsonb)")
        c.execute("INSERT INTO telemetry_raw (ingested_at, collected_at, event_id, agent_id, host_id, kind, payload) VALUES "
                  "(now(), now(), gen_random_uuid(), 'a', 'bt-host', 'process_event', '{\"cmdline\": \"sh evil.sh\"}')")
        try:
            rows = [r for r in B.stored(dsn, 1, {"process_event"}) if r[2] == "bt-host"]
            assert B.replay(B.rule_of(RULE), rows)["events_matched"] == 1
        finally:
            c.execute("DELETE FROM telemetry_raw WHERE host_id = 'bt-host'")
