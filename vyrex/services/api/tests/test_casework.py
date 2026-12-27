"""Tasks and observables of a case, asked the way the console asks."""
from __future__ import annotations

import asyncio
import uuid

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app import db
from app.routers import casework as cw
from app.routers import intel
from tests.test_investigations import _db_available

pytestmark = pytest.mark.skipif(not _db_available(), reason="no Postgres available")
go = asyncio.run
SHA = "a3" * 32


@pytest.fixture()
def case():
    tag = f"cw-{uuid.uuid4().hex[:8]}"
    i = go(db.execute("INSERT INTO incidents (title, severity) VALUES (%s, 'high') RETURNING id", (tag,)))["id"]
    go(db.execute("INSERT INTO assets (host_id, hostname) VALUES (%s, %s)", (tag, f"{tag}.lab.example")))
    yield i, tag
    go(db.execute("DELETE FROM incidents WHERE id = %s", (i,)))
    go(db.execute("DELETE FROM findings WHERE asset_id = %s", (tag,)))
    go(db.execute("DELETE FROM assets WHERE host_id = %s", (tag,)))


def add(i, value, **k):
    return go(cw.add_observable(i, cw.ObservableIn(value=value, **k)))


def refused(f, code):
    with pytest.raises(HTTPException) as e:
        f()
    assert e.value.status_code == code
    return e.value.detail


def test_a_value_is_kept_in_the_spelling_the_machines_report(case):
    """`evil[.]example` marked as an indicator was stored as written, and so it matched nothing, ever."""
    i, tag = case
    for typed, kind, kept in (("hxxps://Evil[.]example/login", "domain", "evil.example"), (" 203[.]0[.]113[.]9 ", "ip", "203.0.113.9"), (SHA.upper(), "hash", SHA)):
        o = add(i, typed, is_ioc=True)
        assert (o["type"], o["value"], o["is_ioc"]) == (kind, kept, True)
    for typed, kind, kept in (("cve-2021-44228", "cve", "CVE-2021-44228"), ("hxxp://evil[.]example/a.sh", "url", "http://evil.example/a.sh"),
                              (f"{tag}.LAB.example", "host", tag), ("invoice.exe", "file", "invoice.exe"), ("/tmp/.x/run", "other", "/tmp/.x/run"), ("the caretaker", "other", "the caretaker")):
        o = add(i, typed)
        assert (o["type"], o["value"]) == (kind, kept), typed
    assert add(i, "ayesha", type="user")["type"] == "user"


def test_what_cannot_be_watched_is_refused_and_not_silently_ignored(case):
    i, _ = case
    for v in ("the caretaker", "invoice.exe", "127.0.0.1", "d41d8cd98f00b204e9800998ecf8427e"):
        assert "only watch for an address, a domain or a SHA-256" in refused(lambda v=v: add(i, v, is_ioc=True), 400)
    assert "SHA-256" in refused(lambda: go(intel.add_watch(intel.WatchIn(value="invoice.exe"))), 400)
    assert "tlp" in refused(lambda: add(i, "203.0.113.9", tlp="purple"), 400)


def test_a_mistake_can_be_taken_back(case):
    i, _ = case
    o = add(i, "203.0.113.9", is_ioc=True, note="from the mail")
    off = add(i, "203.0.113.9", is_ioc=False, tlp="red")
    assert off["id"] == o["id"] and not off["is_ioc"] and off["tlp"] == "red" and off["note"] == "from the mail"
    assert go(cw.remove_observable(i, o["id"]))["removed"] and go(cw.list_observables(i)) == []
    refused(lambda: go(cw.remove_observable(i, o["id"])), 404)


def test_a_case_that_does_not_exist_is_said_so():
    refused(lambda: add(-1, "203.0.113.9"), 404)
    refused(lambda: go(cw.add_task(-1, cw.TaskIn(title="x"))), 404)
    refused(lambda: go(cw.auto_observables(-1)), 404)
    refused(lambda: go(cw.patch_task(-1, cw.TaskPatch(status="done"))), 404)
    with pytest.raises(ValidationError):
        cw.TaskIn(title="   ")


def test_a_task_opened_again_is_not_done(case):
    i, _ = case
    t = go(cw.add_task(i, cw.TaskIn(title=" Look at the logs ")))
    assert t["title"] == "Look at the logs"
    assert go(cw.patch_task(t["id"], cw.TaskPatch(status="done")))["completed_at"]
    assert go(cw.patch_task(t["id"], cw.TaskPatch(assignee="ana")))["completed_at"]
    assert go(cw.patch_task(t["id"], cw.TaskPatch(status="todo")))["completed_at"] is None


def test_the_findings_fill_the_case_with_what_the_detector_understands(case):
    """A feed calls it `ip-dst`. Kept under that name the detector skipped it."""
    i, tag = case
    f = go(db.execute("""INSERT INTO findings (dedup_key, domain, asset_id, title, severity, threat_intel, evidence, cve_id)
        VALUES (%s, 'system', %s, 't', 'high', '{"type": "ip-dst", "indicator": "198.51.100.7"}', '{"actor": {"login_user": "ayesha", "login_ip": "192.0.2.4"}}', 'CVE-1999-0002')
        RETURNING id""", (tag, tag)))["id"]
    go(db.execute("INSERT INTO incident_findings (incident_id, finding_id) VALUES (%s, %s)", (i, f)))
    assert go(cw.auto_observables(i)) == {"seeded": 5}
    assert {(o["type"], o["value"], o["is_ioc"]) for o in go(cw.list_observables(i))} == {
        ("ip", "198.51.100.7", True), ("host", tag, False), ("cve", "CVE-1999-0002", False), ("user", "ayesha", False), ("ip", "192.0.2.4", False)}
    assert go(cw.auto_observables(i)) == {"seeded": 0}
