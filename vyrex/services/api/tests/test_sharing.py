"""Threat sharing (C4), API side: a real exchange made by tools/psi, imported and shown as evidence."""
from __future__ import annotations

import json
import pathlib
import sys

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import schema, sharing
from app.config import settings
from app.routers import sharing as R

psycopg = pytest.importorskip("psycopg")
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "tools/psi"))


@pytest.mark.parametrize("raw,want", [
    ("EVIL[.]Example.com.", ("domain", "evil.example.com")), ("::ffff:203.0.113.9", ("ip", "203.0.113.9")),
    ("2001:DB8::0001", ("ip", "2001:db8::1")), ("bücher.example", ("domain", "xn--bcher-kva.example")),
    ("A" * 40, ("sha1", "a" * 40))])
def test_canonical_forms(raw, want):
    assert sharing.canonical(raw) == want
    assert sharing.canonical(want[1]) == want


@pytest.mark.parametrize("raw", ["", "10.1.2.3", "fe80::1", "printer.local", "http://x.example/a", "localhost", "1.2.3",
                                 "d41d8cd98f00b204e9800998ecf8427e", "a b.example.com"])
def test_not_shareable(raw):
    with pytest.raises(sharing.Rejected):
        sharing.canonical(raw)


@pytest.fixture
def world(tmp_path, monkeypatch):
    import sneakernet as S
    try:
        c = psycopg.connect(settings.postgres_dsn, autocommit=True, connect_timeout=2)
    except psycopg.Error:
        pytest.skip("no Postgres available")
    schema.ensure_schema()
    a, b = S.Home.create(tmp_path / "A"), S.Home.create(tmp_path / "B")
    monkeypatch.setenv("SHARING_SITE_PUBKEY", a.pub)
    c.execute("ALTER TABLE findings ADD COLUMN IF NOT EXISTS threat_intel jsonb")
    ids = [c.execute("INSERT INTO findings (domain, title, severity, fingerprint, threat_intel, last_seen) VALUES "
                     "('system','psi','high',%s,%s, now()) RETURNING id", (f"psi-{i}", json.dumps({"indicator": v}))).fetchone()[0]
           for i, v in enumerate(["Shared.example.com", "alone.example.com", "10.0.0.5"])]
    app = FastAPI()
    app.include_router(R.router)
    try:
        with TestClient(app) as t:
            yield c, t, S, a, b, ids, tmp_path
    finally:
        c.execute("DELETE FROM sharing_matches; DELETE FROM sharing_records; DELETE FROM findings WHERE title = 'psi'")
        c.close()


def test_from_observed_indicators_to_evidence_on_the_finding(world):
    c, t, S, a, b, ids, tmp = world
    assert t.get("/sharing/matches").json()["available"] is False
    assert t.get(f"/findings/{ids[0]}/also-seen").json()["also_seen"] is None          # never asked
    ours = t.get("/sharing/indicators").json()
    assert {"type": "domain", "value": "shared.example.com"} in ours["indicators"] and ours["left_out"]
    (tmp / "ours.json").write_text(json.dumps(ours))
    (tmp / "theirs.txt").write_text("shared.example.com\nsecret-of-b.example.com")
    q = S.request(a, b.pub, "Site B", tmp / "ours.json", tmp / "usb")
    r = S.respond(b, a.pub, "Site A", tmp / "theirs.txt", q["file"], tmp / "usb")
    o = S.open_(a, r["file"])
    before = c.execute("SELECT count(*) FROM action_audit").fetchone()[0]
    for rec in (q["record"], o["record"]):
        assert t.post("/sharing/records", json=json.loads(pathlib.Path(rec).read_text())).json()["imported"] is True
    again = t.post("/sharing/records", json=json.loads(pathlib.Path(o["record"]).read_text())).json()
    assert again["imported"] is False
    assert c.execute("SELECT count(*) FROM action_audit").fetchone()[0] == before + 2
    seen = t.get(f"/findings/{ids[0]}/also-seen").json()
    assert seen["also_seen"] is True and seen["evidence"][0]["partner"] == "Site B" and "not our observation" in seen["limit"]
    assert t.get(f"/findings/{ids[1]}/also-seen").json()["also_seen"] is False
    assert t.get(f"/findings/{ids[2]}/also-seen").json()["also_seen"] is None          # internal address, not shareable
    m = t.get("/sharing/matches").json()
    assert m["total"] == 1 and m["indicators"][0]["finding_ids"] == [ids[0]]
    assert "secret-of-b" not in json.dumps(m) and len(t.get("/sharing/exchanges").json()["records"]) == 2


def test_a_forged_record_is_refused(world, monkeypatch):
    _, t, S, a, b, _, tmp = world
    (tmp / "x.txt").write_text("shared.example.com")
    rec = json.loads(pathlib.Path(S.request(b, a.pub, "A", tmp / "x.txt", tmp / "usb")["record"]).read_text())
    assert t.post("/sharing/records", json=rec).status_code == 422                     # signed by the other site
    mine = json.loads(pathlib.Path(S.request(a, b.pub, "B", tmp / "x.txt", tmp / "usb")["record"]).read_text())
    mine["record"] = mine["record"].replace('"own_count": 1', '"own_count": 9')
    assert t.post("/sharing/records", json=mine).status_code == 422
    monkeypatch.delenv("SHARING_SITE_PUBKEY")
    assert t.post("/sharing/records", json=mine).status_code == 503
