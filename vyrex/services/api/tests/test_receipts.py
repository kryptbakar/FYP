"""Provenance receipts (D5): app/receipts.py, its router, the reports, and the offline verifier."""
from __future__ import annotations

import asyncio
import copy
import importlib.util
import json
import pathlib
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import receipts as R, schema, signing
from app.config import settings
from app.routers import receipts as RR, reports

psycopg = pytest.importorskip("psycopg")
ROOT = pathlib.Path(__file__).resolve().parents[3]
HOST = "receipt-test-host"


def _has_db() -> bool:
    try:
        psycopg.connect(settings.postgres_dsn, connect_timeout=2).close()
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _has_db(), reason="no Postgres available")


def offline():
    path = ROOT / "tools/receipts/verify_receipts.py"
    spec = importlib.util.spec_from_file_location("verify_receipts", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@pytest.fixture
def key(tmp_path, monkeypatch):
    path = tmp_path / "receipt.key"
    R._new_key(str(path))
    monkeypatch.setattr(R, "KEY_PATH", str(path))
    monkeypatch.setattr(R, "RETIRED_RAW", "")
    R._cache.clear()
    yield path
    R._cache.clear()


@pytest.fixture
def world(key):
    schema.ensure_schema()
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as c:
        c.execute("INSERT INTO assets (host_id) VALUES (%s) ON CONFLICT DO NOTHING", (HOST,))
        for i, score in enumerate((91.5, 72, 10)):
            c.execute("INSERT INTO findings (asset_id, domain, title, severity, risk_score, kev, fingerprint) "
                      "VALUES (%s,'system',%s,'high',%s,%s,%s)", (HOST, f"t{i}", score, i == 0, f"rcpt-{i}"))
        app = FastAPI()
        app.include_router(RR.router)
        app.include_router(reports.router)
        try:
            with TestClient(app) as t:
                yield c, t
        finally:
            c.execute("DELETE FROM reports WHERE content->'provenance' IS NOT NULL")
            c.execute("DELETE FROM findings WHERE asset_id = %s", (HOST,))
            c.execute("DELETE FROM assets WHERE host_id = %s", (HOST,))


def verdict(t, item, **kw):
    return t.post("/receipts/verify", json=[{"receipt": item["receipt"], **kw}]).json()["results"][0]


def test_same_then_data_changed(world):
    c, t = world
    item = t.get("/receipts/metrics/findings.scored").json()
    assert item["value"] == item["rows"] and verdict(t, item)["verdict"] == "same"
    c.execute("UPDATE findings SET risk_score = 11 WHERE fingerprint = 'rcpt-2'")     # the count does not move
    v = verdict(t, item)
    assert v["verdict"] == "data_changed" and "still the same" in v["reason"]


def test_a_changed_receipt_and_a_changed_number_are_both_tampered(world):
    _, t = world
    item = t.get("/receipts/metrics/findings.kev").json()
    forged = copy.deepcopy(item)
    p = json.loads(forged["receipt"]["payload"])
    p["value"] = 0
    forged["receipt"]["payload"] = R.canonical(p)
    assert verdict(t, forged)["verdict"] == "tampered"
    assert verdict(t, item, shown=item["value"] + 1, compare_shown=True)["verdict"] == "tampered"
    assert verdict(t, item, shown=float(item["value"]), compare_shown=True)["verdict"] == "same"


def test_nothing_outside_the_registry(world):
    _, t = world
    assert t.get("/receipts/metrics/users.password").status_code == 404
    assert t.get("/receipts/metrics/finding.risk_score").status_code == 422             # id is required
    assert t.get("/receipts/metrics/finding.risk_score?finding_id=1%20OR%201=1").status_code == 422


def test_the_rows_hash_in_sql_equals_the_written_specification(world):
    c, t = world
    item = t.get("/receipts/metrics/findings.scored").json()
    rows = [r[0] for r in c.execute("SELECT to_jsonb(r)::text FROM (" + R.DATASETS["findings.scored"].sql + ") r")]
    assert json.loads(item["receipt"]["payload"])["rows"]["sha256"] == R.fold_rows(rows[::-1])


def test_old_receipts_verify_after_a_rotation_and_backdating_does_not(world, tmp_path, monkeypatch):
    _, t = world
    item = t.get("/receipts/metrics/assets.total").json()
    retired = json.dumps([{"pubkey": R.public_keys()[0]["pubkey"], "retired_at": R.now()}])
    old_path = R.KEY_PATH
    R._new_key(str(tmp_path / "next.key"))
    monkeypatch.setattr(R, "KEY_PATH", str(tmp_path / "next.key"))
    assert verdict(t, item)["verdict"] == "unknown_key"
    monkeypatch.setattr(R, "RETIRED_RAW", retired)
    assert verdict(t, item)["verdict"] == "same"
    monkeypatch.setattr(R, "KEY_PATH", old_path)                        # someone still holds the old key
    time.sleep(0.01)
    late = t.get("/receipts/metrics/assets.total").json()
    monkeypatch.setattr(R, "KEY_PATH", str(tmp_path / "next.key"))
    assert verdict(t, late)["verdict"] == "tampered"


def test_the_command_signing_key_is_refused(world, monkeypatch):
    _, t = world
    try:
        signing.public_key_b64()
    except Exception:
        pytest.skip("no command key here")
    monkeypatch.setattr(R, "KEY_PATH", signing.KEY_PATH)
    r = t.get("/receipts/metrics/assets.total")
    assert r.status_code == 503 and "key of their own" in r.json()["detail"]


def test_admin_numbers_are_withheld_from_other_roles(world):
    out = asyncio.run(R.issue([("defense.decisions", {}), ("assets.total", {})], is_admin=False))
    assert out["items"][0]["receipt"] is None and out["items"][0]["reason"] == "admin role required"
    assert out["items"][1]["receipt"]


@pytest.mark.parametrize("kind", ["posture", "compliance", "executive"])
def test_a_report_checks_offline_and_every_edit_shows(world, kind):
    _, t = world
    made = t.post("/reports", json={"type": kind}).json()
    content = t.get(f"/reports/{made['id']}").json()["content"]        # after the trip through jsonb
    assert t.get(f"/reports/{made['id']}/verify").json()["intact"] is True
    O = offline()
    keys = O.load_keys(t.get("/receipts/keys").json())
    rows = O.check_report(content, keys)
    assert len(rows) + len(content["provenance"]["not_available"]) == len(R.REPORTS[kind])

    edited = copy.deepcopy(content)
    edited["note"] = "all good"
    with pytest.raises(O.Bad, match="text or lists"):
        O.check_report(edited, keys)
    moved = copy.deepcopy(content)
    e = moved["provenance"]["entries"]
    e[0]["receipt"], e[1]["receipt"] = e[1]["receipt"], e[0]["receipt"]
    with pytest.raises(O.Bad, match="moved"):
        O.check_report(moved, keys)
    with pytest.raises(O.Unknown):
        O.check_report(content, {})


def test_a_report_without_a_key_says_so(world, monkeypatch):
    _, t = world
    monkeypatch.setattr(R, "KEY_PATH", "/nonexistent/key")
    made = t.post("/reports", json={"type": "posture"}).json()
    assert made["content"]["provenance"] is None and "not found" in made["content"]["provenance_missing"]
    assert made["content"]["kpis"]["open_findings"] >= 3


def test_every_metric_and_set_runs(world):
    _, t = world
    for name in R.SETS:
        body = t.get(f"/receipts/sets/{name}").json()
        for i in body["items"]:
            assert i["receipt"] or i["reason"], i
