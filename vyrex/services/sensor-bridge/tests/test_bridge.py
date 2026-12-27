"""sensor-bridge: resume, don't re-send (review fix D2) — the bridge's first tests.

Before: offsets lived only in memory, so a restart re-read every log from byte 0 and
re-published everything, each time under a NEW random event_id (so downstream could never
de-duplicate the copies). A line the tool was still writing was parsed, failed and skipped
forever, and a truncated/rotated log was never read again.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bridge as B  # noqa: E402

ALERT = {"event_type": "alert", "src_ip": "10.0.0.5", "dest_ip": "203.0.113.45", "dest_port": 4444,
         "proto": "TCP", "alert": {"signature": "ET C2 beacon", "signature_id": 1, "severity": 1,
                                   "category": "trojan"}}


class FakePub:
    def __init__(self):
        self.sent = []

    async def send(self, e):
        self.sent.append(e)


@pytest.fixture()
def eve(tmp_path, monkeypatch):
    path = tmp_path / "eve.json"
    path.write_text("")
    monkeypatch.setattr(B, "EVE_PATH", path)
    monkeypatch.setattr(B, "ZEEK_DIR", tmp_path / "no-zeek")
    monkeypatch.setattr(B, "FALCO_LOG", tmp_path / "no-falco.json")
    monkeypatch.setattr(B, "STATE_FILE", tmp_path / "state" / "offsets.json")
    return path


def _append(path: Path, n: int, partial: str = "") -> None:
    with path.open("a") as fh:
        for i in range(n):
            fh.write(json.dumps({**ALERT, "flow_id": i}) + "\n")
        fh.write(partial)


def _run(state=None):
    """One poll, as a freshly started bridge would do it (state loaded from disk)."""
    pub = FakePub()
    st = B.load_offsets() if state is None else state
    asyncio.run(B.tail_step(pub, st))
    return pub.sent


def test_a_restart_resumes_instead_of_re_sending_everything(eve):
    _append(eve, 3)
    assert len(_run()) == 3
    assert _run() == [], "restarted bridge re-published lines it had already sent"
    _append(eve, 2)
    assert len(_run()) == 2, "only the new lines after the restart"


def test_event_ids_are_deterministic_so_copies_can_be_deduplicated(eve):
    _append(eve, 2)
    first = [e["event_id"] for e in _run()]
    B.STATE_FILE.unlink()                       # lost state: everything is re-read...
    again = [e["event_id"] for e in _run()]
    assert first == again, "...but under the SAME ids, so the broker drops the copies"
    assert len(set(first)) == 2


def test_a_half_written_line_is_not_consumed_until_it_is_complete(eve):
    tail = json.dumps({**ALERT, "flow_id": 99})
    _append(eve, 1, partial=tail[:20])          # the tool is mid-write
    assert len(_run()) == 1
    with eve.open("a") as fh:
        fh.write(tail[20:] + "\n")              # ...and finishes the line
    sent = _run()
    assert len(sent) == 1, "the completed line must be delivered, not lost"


def test_a_truncated_log_is_read_again_from_the_start(eve):
    _append(eve, 4)
    _run()
    eve.write_text("")                          # truncated (e.g. copytruncate rotation)
    _append(eve, 1)
    assert len(_run()) == 1


def test_a_rotated_log_is_detected_by_inode(eve):
    _append(eve, 4)
    _run()
    os.rename(eve, eve.with_suffix(".1"))       # rotated away; a new file takes its name
    eve.write_text("")
    _append(eve, 6)                             # bigger than the old offset? does not matter
    assert len(_run()) == 6


def test_the_broker_dedup_header_carries_the_event_id():
    sent = []

    class JS:
        async def publish(self, subject, data, headers=None):
            sent.append(headers)

    e = {"kind": "ids_alert", "event_id": "abc"}
    asyncio.run(B.Publisher(JS()).send(e))
    assert sent == [{"Nats-Msg-Id": "abc"}]


# ------------------------------------------------------------- broker TLS ----
def test_broker_tls_verifies_against_the_platform_ca(tmp_path, monkeypatch):
    """The broker requires TLS (deploy/nats/nats.conf). The bridge must verify its cert
    (chain + hostname) against NATS_CA_FILE, and send nothing in clear."""
    import ssl
    import subprocess
    ca = tmp_path / "ca.crt"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=t", "-keyout", str(tmp_path / "ca.key"), "-out", str(ca)],
                   check=True, capture_output=True)
    monkeypatch.setenv("NATS_CA_FILE", str(ca))
    ctx = B.nats_tls()["tls"]
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    monkeypatch.delenv("NATS_CA_FILE")
    assert B.nats_tls() == {}



# ------------------------------------------------ review findings (2026-12-01) ----
def test_a_new_line_after_copytruncate_does_not_reuse_an_old_id(eve):
    """Same inode, offset back to 0: position alone used to give the new alert the old
    alert's id, so the broker dropped it as a duplicate."""
    _append(eve, 2)
    old_ids = {e["event_id"] for e in _run()}
    eve.write_text("")                                     # copytruncate keeps the inode
    with eve.open("a") as fh:
        fh.write(json.dumps({**ALERT, "flow_id": 777, "src_ip": "10.0.0.99"}) + "\n")
    (new,) = _run()
    assert new["event_id"] not in old_ids


def test_a_re_read_line_keeps_the_same_id_and_timestamp(eve):
    """Re-reading (lost state, or `--once` after the tailer) must give the SAME
    (event_id, ingested_at) key, or TimescaleDB stores the line twice."""
    with eve.open("a") as fh:
        fh.write(json.dumps({**ALERT, "flow_id": 5, "timestamp": "2026-11-30T10:11:12.123456+0000"}) + "\n")
    first = _run()
    B.STATE_FILE.unlink()
    again = _run()
    assert [(e["event_id"], e["ingested_at"]) for e in first] == [(e["event_id"], e["ingested_at"]) for e in again]
    assert first[0]["ingested_at"].startswith("2026-11-30T10:11:12.123456")


def test_sensor_timestamps_are_parsed_from_each_tools_format():
    assert B.event_time("2026-11-30T10:11:12.123456+0000") == "2026-11-30T10:11:12.123456+00:00"
    assert B.event_time("2026-11-30T10:11:12.123456789Z") == "2026-11-30T10:11:12.123456+00:00"
    assert B.event_time(1764497472.5).startswith("2025-")            # Zeek epoch seconds
    assert B.event_time("not a time") is None and B.event_time(None) is None


def test_a_quiet_network_and_a_dead_sensor_are_told_apart(eve):
    """No alert for a day: is Suricata watching a quiet network or has it died? Its log knows."""
    assert B.feed_event() is not None and B.feed_event()["payload"]["quiet_s"]["suricata"] < 60
    os.utime(eve, (1_800_000_000, 1_800_000_000))
    e = B.feed_event(at=1_800_002_000)
    assert e["payload"] == {"log": "sensor_feed", "quiet_s": {"suricata": 2000.0}} and e["kind"] == "traffic_metadata"
    eve.unlink()
    assert B.feed_event() is None              # no sensor here: nothing is claimed about one


SCHEMA = Path(__file__).resolve().parents[3] / "schema/telemetry/v1/envelope.schema.json"


@pytest.mark.skipif(not SCHEMA.exists(), reason="the event format is not beside the service here")
def test_every_event_fits_the_format_the_worker_checks(eve):
    """Found live on 2026-12-27: an event without a source reference carried `null` there, and the
    worker refused it. That was every Zeek line without a uid and the sensors' own sign of life."""
    jsonschema = pytest.importorskip("jsonschema")
    check = jsonschema.Draft202012Validator(json.loads(SCHEMA.read_text())).validate
    for e in (B.feed_event(),
              B.envelope("traffic_metadata", "zeek", {"log": "capture_loss"}, raw_ref=None),
              B.envelope("runtime_alert", "falco", {"output": "x"}, raw_ref="r" * 900)):
        check(e)
