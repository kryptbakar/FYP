"""wazuh-bridge against a pretend manager that answers in the shapes of Wazuh's own API description
(api/api/spec/spec.yaml, v4.9). No real manager was run for these tests."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bridge as B  # noqa: E402

NOW = datetime.now(timezone.utc)


def z(**ago) -> str:
    return (NOW - timedelta(**ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Pretend:
    def __init__(self):
        self.agents = [{"id": "000", "name": "manager", "status": "active"}, {"id": "001", "name": "web-01", "status": "active"}, {"id": "002", "name": "off-01", "status": "disconnected"}]
        self.files = [{"file": f"/etc/f{i}", "changes": 1, "date": z(days=30), "type": "file", "size": 3, "sha256": "aa"} for i in range(1200)]
        self.checks = [{"id": 6501, "title": "Ensure auditd is installed", "result": "failed", "rationale": "r", "compliance": [{"value": "4.1.1", "key": "cis"}, {"value": "5.1", "key": "cis_csc"}]},
                       {"id": 6502, "title": "Other", "result": "passed", "compliance": []}]
        self.asked: list[str] = []

    def __call__(self, r: httpx.Request) -> httpx.Response:
        path = r.url.path
        self.asked.append(path)
        if path == "/security/user/authenticate":
            return httpx.Response(200 if r.headers.get("authorization", "").startswith("Basic ") else 401, json={"data": {"token": "t"}})
        assert r.headers["authorization"] == "Bearer t"
        items = {"/agents": self.agents, "/sca/001": [{"policy_id": "cis_ubuntu24-04", "name": "CIS Ubuntu 24.04"}], "/sca/001/checks/cis_ubuntu24-04": self.checks,
                 "/syscheck/001": sorted(self.files, key=lambda f: f["date"], reverse=True)}.get(path)
        if items is None:
            return httpx.Response(404, json={})
        o, n = int(r.url.params["offset"]), int(r.url.params["limit"])
        assert n <= 500
        return httpx.Response(200, json={"data": {"affected_items": items[o:o + n], "total_affected_items": len(items)}, "error": 0})


@pytest.fixture()
def wz():
    p = Pretend()
    return p, lambda mem: B.from_live(B.Manager(httpx.Client(transport=httpx.MockTransport(p))), mem)


def kinds(events, kind):
    return [e for e in events if e["kind"] == kind]


def test_an_inventory_is_not_a_thousand_changes(wz):
    p, pull = wz
    p.files += [{"file": "/etc/passwd", "changes": 4, "date": z(hours=2), "type": "file", "sha256": "bb"}, {"file": "/etc/new", "changes": 1, "date": z(hours=1), "type": "file"}]
    got = pull(B.Memory())
    fim = kinds(got, "fim_event")
    assert [(e["payload"]["path"], e["payload"]["change"]) for e in fim] == [("/etc/passwd", "modified")]     # /etc/new may be the first inventory
    assert fim[0]["host"]["host_id"] == "web-01" and fim[0]["collected_at"] == p.files[-2]["date"]


def test_only_what_is_new_comes_the_next_time(wz):
    p, pull = wz
    mem = B.Memory()
    pull(mem)
    again = pull(mem)
    assert not kinds(again, "fim_event") and [e["payload"]["scan_type"] for e in again] == ["pull"]
    p.files.append({"file": "/etc/cron.d/x", "changes": 1, "date": z(seconds=0), "type": "file"})
    p.checks[1]["result"] = "failed"
    third = pull(mem)
    assert [(e["payload"]["path"], e["payload"]["change"]) for e in kinds(third, "fim_event")] == [("/etc/cron.d/x", "created")]
    assert [e["payload"]["check_id"] for e in third if e["payload"].get("scan_type") == "cis_sca"] == [6502]


def test_the_same_change_keeps_its_id_after_a_restart(wz):
    p, pull = wz
    p.files.append({"file": "/etc/passwd", "changes": 2, "date": z(hours=2), "type": "file", "sha256": "bb"})
    a, b = (kinds(pull(B.Memory()), "fim_event")[0]["event_id"] for _ in range(2))
    assert a == b


def test_every_active_machine_and_not_the_manager(wz, monkeypatch):
    p, pull = wz
    pull(B.Memory())
    assert "/syscheck/001" in p.asked and "/syscheck/000" not in p.asked and "/syscheck/002" not in p.asked
    monkeypatch.setenv("WAZUH_TARGET_AGENT", "002")
    assert B.Manager(httpx.Client(transport=httpx.MockTransport(p))).machines() == [("002", "off-01")]


def test_the_cis_number_is_read_in_both_shapes():
    assert B.cis_numbers([{"value": "4.1.1", "key": "cis"}, {"value": "5.1", "key": "cis_csc"}]) == ["4.1.1"]
    assert B.cis_numbers([{"cis": ["5.2.7"]}, {"cis_csc": ["4.3"]}]) == ["5.2.7"] and B.cis_numbers(None) == []


def test_the_samples_still_make_events():
    got = B.from_files()
    assert len(kinds(got, "fim_event")) == 4 and len(kinds(got, "scan_finding")) == 4
    assert [e["payload"]["change"] for e in kinds(got, "fim_event")] == ["modified", "modified", "created", "created"]


def test_a_refused_login_is_said_plainly():
    with pytest.raises(RuntimeError, match="WAZUH_API_PASSWORD"):
        B.Manager(httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(401, json={}))))


SCHEMA = Path(__file__).resolve().parents[3] / "schema/telemetry/v1/envelope.schema.json"


@pytest.mark.skipif(not SCHEMA.exists(), reason="the event format is not beside the service here")
def test_every_event_fits_the_format_the_worker_checks(wz):
    """An event that does not is refused by the worker and never seen again."""
    jsonschema = pytest.importorskip("jsonschema")
    check = jsonschema.Draft202012Validator(json.loads(SCHEMA.read_text())).validate
    p, pull = wz
    p.files += [{"file": "/srv/" + "x" * 900, "changes": 4, "date": z(hours=2), "type": "file", "sha256": "bb"}, {"file": "/etc/no-hash", "changes": 3, "date": z(hours=1), "type": "file"}]
    p.checks.append({"title": "no number", "result": "not applicable"})
    got = pull(B.Memory())
    assert {e["kind"] for e in got} == {"fim_event", "scan_finding"}
    for e in got:
        check(e)
