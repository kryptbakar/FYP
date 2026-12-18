"""FR-TIN-02: the Zeek and Falco connectors, run over the shipped fixtures.

Each fixture line must become an envelope that
  * names the right tool (source_tool) and telemetry kind (the JetStream subject),
  * carries the sensor's own event time, not the time the bridge read it,
  * passes the SAME schema the workers re-validate against (schema/telemetry/v1), so it is
    stored rather than dead-lettered.

The fixtures are the files `make sensors-test` and the tools profile mount:
tools/sensors/data/zeek/conn.log (Zeek JSON, LogAscii::use_json=T) and
tools/sensors/data/falco/events.json (Falco file_output, JSON lines).
"""
from __future__ import annotations

import asyncio
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bridge as B  # noqa: E402

FIXTURES = ROOT / "tools" / "sensors" / "data"
SCHEMA = json.loads((ROOT / "schema" / "telemetry" / "v1" / "envelope.schema.json").read_text())


class FakePub:
    def __init__(self):
        self.sent = []

    async def send(self, e):
        self.sent.append(e)


@pytest.fixture()
def sensors(tmp_path, monkeypatch):
    """The fixture files in a scratch dir, wired in as the bridge's Zeek and Falco inputs."""
    zeek = tmp_path / "zeek"
    shutil.copytree(FIXTURES / "zeek", zeek)
    falco = tmp_path / "events.json"
    shutil.copy(FIXTURES / "falco" / "events.json", falco)
    monkeypatch.setattr(B, "EVE_PATH", tmp_path / "no-eve.json")
    monkeypatch.setattr(B, "ZEEK_DIR", zeek)
    monkeypatch.setattr(B, "FALCO_LOG", falco)
    monkeypatch.setattr(B, "STATE_FILE", tmp_path / "state" / "offsets.json")
    return zeek, falco


def _publish_all() -> list[dict]:
    pub = FakePub()
    asyncio.run(B.tail_step(pub, {}, persist=False))
    return pub.sent


def _lines(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def test_every_zeek_fixture_line_becomes_a_zeek_traffic_metadata_envelope(sensors):
    zeek, _ = sensors
    # every log in the fixture dir (conn, dns), in the bridge's order: files sorted by name
    want = [(p.stem, rec) for p in sorted(zeek.glob("*.log")) for rec in _lines(p)]
    assert {name for name, _ in want} >= {"conn", "dns"}
    got = [e for e in _publish_all() if e["source_tool"] == "zeek"]
    assert len(got) == len(want)
    for env, (name, rec) in zip(got, want):
        assert env["kind"] == "traffic_metadata"
        assert env["payload"]["log"] == name                     # the log's name, from the file
        assert env["payload"]["uid"] == rec["uid"] == env["raw_ref"]
        assert env["payload"]["id.resp_h"] == rec["id.resp_h"]
        # the record's own time (Zeek ts, epoch seconds), not the read time
        assert env["collected_at"] == B.event_time(rec["ts"])
        assert env["collected_at"].startswith("2024-06-01")


def test_every_falco_fixture_line_becomes_a_falco_runtime_alert_envelope(sensors):
    _, falco = sensors
    want = _lines(falco)
    got = [e for e in _publish_all() if e["source_tool"] == "falco"]
    assert len(got) == len(want) >= 1
    for env, rec in zip(got, want):
        assert env["kind"] == "runtime_alert"
        assert env["payload"]["rule"] == rec["rule"]
        assert env["payload"]["priority"] == rec["priority"]
        assert env["payload"]["fields"] == rec["output_fields"]
        assert env["collected_at"] == B.event_time(rec["time"])
        assert env["collected_at"].startswith("2026-06-02T10:30")


def test_the_envelopes_pass_the_schema_the_workers_enforce(sensors):
    jsonschema = pytest.importorskip("jsonschema")
    validator = jsonschema.Draft202012Validator(SCHEMA)
    sent = _publish_all()
    assert {e["source_tool"] for e in sent} == {"zeek", "falco"}
    for e in sent:
        errors = [err.message for err in validator.iter_errors(e)]
        assert not errors, (e["source_tool"], errors)


def test_the_subject_is_the_telemetry_kind(sensors):
    """Workers subscribe to telemetry.v1.>; the bridge publishes on telemetry.v1.<kind>."""
    class JS:
        def __init__(self):
            self.subjects = []

        async def publish(self, subject, data, headers=None):
            self.subjects.append(subject)

    js = JS()
    asyncio.run(B.tail_step(B.Publisher(js), {}, persist=False))
    assert set(js.subjects) == {"telemetry.v1.traffic_metadata", "telemetry.v1.runtime_alert"}


def test_zeek_tsv_logs_are_reported_not_silently_dropped(sensors, caplog):
    """Zeek writes TSV unless LogAscii::use_json=T. The bridge reads JSON only, so a TSV log
    yields nothing; it must say so once per file instead of skipping every line in silence."""
    zeek, _ = sensors
    (zeek / "weird.log").write_text(
        "#separator \\x09\n#fields\tts\tuid\tname\n1717200000.0\tCx1\tdns_unmatched_msg\n"
        "1717200001.0\tCx2\tdns_unmatched_reply\n")
    with caplog.at_level("WARNING", logger="sensor-bridge"):
        sent = _publish_all()
    assert not [e for e in sent if e["payload"].get("log") == "weird"]
    warnings = [r.getMessage() for r in caplog.records if "use_json" in r.getMessage()]
    assert len(warnings) == 1 and "weird.log" in warnings[0]
