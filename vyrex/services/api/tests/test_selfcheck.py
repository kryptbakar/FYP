"""VYREX says so when it, or one of its agents, is not all right.

Found 2026-12-27: an intruder who stopped the agent raised nothing at all.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import os
import socket
import ssl
import threading
import uuid

import pytest

from app import db, duty, selfcheck
from app.config import settings
from app.selfcheck import Check, keep


def _db_available() -> bool:
    try:
        import psycopg
        with psycopg.connect(settings.postgres_dsn, connect_timeout=2) as c:
            return c.execute("SELECT to_regclass('public.self_checks') IS NOT NULL").fetchone()[0]
    except Exception:  # noqa: BLE001
        return False


needs_db = pytest.mark.skipif(not (os.environ.get("POSTGRES_DB") and _db_available()), reason="needs a database with the schema")


def go(coro):
    return asyncio.run(coro)


def x(sql, p=None):
    return go(db.fetch(sql, p or {}))


@pytest.fixture()
def host():
    h = "sc-" + uuid.uuid4().hex[:8]
    yield h
    for t, c in (("self_checks", "name"), ("notifications", "dedup_key"), ("agent_clock", "agent_id"), ("findings", "asset_id"), ("assets", "host_id")):
        go(db.execute(f"DELETE FROM {t} WHERE {c} LIKE %(h)s", {"h": f"%{h}%"}))


def told(h):
    return x("SELECT severity, title, body, acknowledged FROM notifications WHERE dedup_key LIKE %(h)s ORDER BY id", {"h": f"self:%{h}%"})


@needs_db
def test_told_once_when_it_breaks_and_once_when_it_is_good_again(host):
    bad = Check(f"t:{host}", "It works", False, "it does not", "It is broken", "critical")
    assert [go(keep(bad)) for _ in range(3)] == [1, 0, 0]
    assert go(keep(bad._replace(ok=None))) == 0, "cannot be judged: nothing changes"
    assert go(keep(bad._replace(ok=True, detail="fine"))) == 1
    a, b = told(host)
    assert (a["severity"], a["title"], a["acknowledged"]) == ("critical", "It is broken", True), "the old alert is closed by itself"
    assert b["severity"] == "low" and b["title"].startswith("All right again")
    assert go(keep(bad._replace(ok=True))) == 0


@needs_db
def test_a_short_restart_is_not_an_alarm(host):
    bad = Check(f"t:{host}", "It works", False, "down", "Down", "high", hold=120)
    assert go(keep(bad)) == 0 and not told(host)
    go(db.execute("UPDATE self_checks SET since = now() - interval '3 minutes' WHERE name = %(n)s", {"n": f"t:{host}"}))
    assert go(keep(bad)) == 1 and len(told(host)) == 1


@needs_db
def test_a_silent_agent_is_reported_and_after_an_attack_it_is_critical(host, monkeypatch):
    monkeypatch.setattr(settings, "timescale_dsn", "")
    monkeypatch.setattr(selfcheck, "STARTED", -1e6)
    go(db.execute("INSERT INTO agent_clock (agent_id, skew_s, seen_at) VALUES (%(h)s, 0, now() - interval '3 minutes')", {"h": host}))

    def mine():
        return next(c for c in go(selfcheck.machines()) if c.name == f"agent:{host}")
    assert mine().ok
    go(db.execute("UPDATE agent_clock SET seen_at = now() - interval '14 minutes' WHERE agent_id = %(h)s", {"h": host}))
    c = mine()
    assert not c.ok and c.severity == "high" and c.title == f"{host} has gone silent" and "14 minutes" in c.detail
    go(db.execute("INSERT INTO assets (host_id) VALUES (%(h)s)", {"h": host}))
    go(db.execute("""INSERT INTO findings (asset_id, domain, title, severity, dedup_key, rule_id, source_tool, first_seen, last_seen)
                     VALUES (%(h)s, 'endpoint', 'Reverse shell', 'HIGH', %(h)s, 'r', 'sigma', now(), now())""", {"h": host}))
    c = mine()
    assert c.severity == "critical" and "Reverse shell" in c.detail
    monkeypatch.setattr(selfcheck, "STARTED", selfcheck.time.monotonic())
    assert go(selfcheck.machines()) == [], "just started: the agents get time to come back"


@needs_db
def test_alive_but_blind_and_nothing_stored_at_all(host, monkeypatch):
    monkeypatch.setattr(settings, "timescale_dsn", "x")
    monkeypatch.setattr(selfcheck, "STARTED", -1e6)
    go(db.execute("INSERT INTO agent_clock (agent_id, skew_s, seen_at) VALUES (%(h)s, 0, now())", {"h": host}))
    monkeypatch.setattr(selfcheck, "_telemetry", lambda dsn: [(host, 1500.0), ("other", 5.0)])
    c = {c.name: c for c in go(selfcheck.machines())}
    assert c[f"agent:{host}"].title == f"{host} answers but reports nothing" and c["events"].ok
    monkeypatch.setattr(selfcheck, "_telemetry", lambda dsn: [(host, 1500.0), ("other", 1600.0)])
    c = {c.name: c for c in go(selfcheck.machines())}
    assert not c["events"].ok and c["events"].severity == "critical" and c[f"agent:{host}"].ok, "one alert, not one per machine"


def test_the_date_of_a_real_certificate_is_read(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    end = dt.datetime(2031, 5, 6, 7, 8, 9)
    key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([])
    crt = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
           .not_valid_before(dt.datetime(2020, 1, 1)).not_valid_after(end).sign(key, hashes.SHA256()))
    f = tmp_path / "both.pem"
    f.write_bytes(crt.public_bytes(serialization.Encoding.PEM) + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f)
    ctx.load_verify_locations(f)
    ctx.verify_mode = ssl.CERT_REQUIRED           # like the edge: it wants the agent's certificate
    srv = socket.create_server(("127.0.0.1", 0))

    def serve():
        s, _ = srv.accept()
        try:
            ctx.wrap_socket(s, server_side=True)
        except (ssl.SSLError, OSError):
            pass
    threading.Thread(target=serve, daemon=True).start()
    assert selfcheck.certificate_end("127.0.0.1", srv.getsockname()[1]).replace(tzinfo=None) == end
    srv.close()


def test_one_broken_check_does_not_switch_off_the_others(monkeypatch):
    seen = []

    async def bad():
        raise ValueError("no")

    async def good():
        seen.append(1)
        return []
    monkeypatch.setattr(selfcheck, "WHAT", ((bad, 0), (good, 0)))
    with pytest.raises(RuntimeError, match="bad: ValueError: no"):
        go(selfcheck.run())
    assert seen


@needs_db
def test_a_message_is_said_once_a_day(host):
    from app.routers.notifications import Message, leave_message
    m = Message(title=f"Two cases are late {host}", severity="high", key=f"late-{host}")
    assert [go(leave_message(m, who="n8n"))["new"] for _ in range(2)] == [True, False]
    row, = x("SELECT kind, severity, ref_id FROM notifications WHERE dedup_key LIKE %(h)s", {"h": f"msg:late-{host}%"})
    assert row == {"kind": "automation", "severity": "high", "ref_id": "n8n"}
    assert any(j[0] == "self_check" for j in duty.JOBS)
