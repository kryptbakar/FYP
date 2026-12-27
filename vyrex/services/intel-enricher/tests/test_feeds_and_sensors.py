"""The threat feed (against a stand-in MISP), the site's own watch list, sensor alerts and site rules."""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone

import db
import httpx
import indicators
import ioc
import pytest
import sensor_alerts
import site_rules

NOW = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
needs_db = pytest.mark.skipif(not os.getenv("INTEL_TEST_DSN"), reason="needs a throwaway Postgres (INTEL_TEST_DSN)")


# ------------------------------------------------------------------ MISP --
def misp(pages, seen=None, status=200):
    """A MISP that answers /attributes/restSearch with one list of attributes per page."""
    def answer(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        if seen is not None:
            seen.append((req.url.path, req.headers["authorization"], body))
        page = pages[body["page"] - 1] if body["page"] <= len(pages) else []
        return httpx.Response(status, json={"response": {"Attribute": page}})
    return httpx.Client(transport=httpx.MockTransport(answer))


def attribute(kind, value, level="1", tags=()):
    return {"type": kind, "value": value, "Event": {"info": "Campaign X", "threat_level_id": level}, "Tag": [{"name": t} for t in tags]}


def test_misp_is_asked_for_published_detection_attributes_and_answers_are_cleaned():
    seen = []
    got = indicators.fetch_misp("https://misp.lab/", "KEY", misp([[
        attribute("ip-dst", "203.0.113.9", tags=['misp-galaxy:malware="Emotet"']), attribute("hostname", "C2.Evil.Example.", "2"),
        attribute("sha256", "A" * 64, "3"), attribute("ip-dst", "127.0.0.1"), attribute("ip-dst", "203.0.113.0/24"), attribute("email-src", "x@y.z")]], seen))
    assert [(g["value"], g["threat_level"]) for g in got] == [("203.0.113.9", "high"), ("c2.evil.example", "medium"), ("a" * 64, "low")]
    assert got[0]["tags"] == ['misp-galaxy:malware="Emotet"'] and got[0]["event_info"] == "Campaign X"
    [(path, key, body)] = seen
    assert path == "/attributes/restSearch" and key == "KEY" and body["to_ids"] and body["published"] and body["enforceWarninglist"]


def test_a_large_feed_is_read_page_by_page():
    full = [attribute("ip-dst", f"198.18.{i // 250}.{i % 250 + 1}") for i in range(5000)]
    assert len(indicators.fetch_misp("http://m", "k", misp([full, full[:3]]))) == 5003


def test_a_misp_that_refuses_raises_so_that_the_last_list_is_kept():
    with pytest.raises(httpx.HTTPStatusError):
        indicators.fetch_misp("http://m", "k", misp([[]], status=403))


# ---------------------------------------------------------- whose address --
def use(ip, host, minutes_ago):
    return {"ip": ip, "host": host, "at": NOW - timedelta(minutes=minutes_ago)}


def test_an_address_belongs_to_the_host_that_used_it_last():
    assert db.owners([use("10.0.0.5", "old", 300), use("10.0.0.5", "new", 1)]) == {"10.0.0.5": "new"}


def test_a_shared_bridge_address_and_loopback_name_nobody():
    assert db.owners([use("127.0.0.1", "a", 9), use("172.17.0.1", "a", 5), use("172.17.0.1", "b", 1), use("10.0.0.1", "a", 1)]) == {"10.0.0.1": "a"}


# --------------------------------------------------------------- sensors --
def ids(**kw):
    return {"host_id": "sensor", "sid": "2024", "signature": "ET EXPLOIT x", "category": "c", "severity": "1", "src_ip": "10.0.0.66", "dest_ip": "10.0.0.5",
            "dest_port": "80", "ports": 1, "blocked": False, "techniques": "T1190", "n": 2, "first": NOW, "last": NOW, "ingested": NOW} | kw


def test_a_network_alert_is_filed_against_the_machine_that_was_attacked():
    f = sensor_alerts.ids_finding(ids(), {"10.0.0.5": "web", "10.0.0.66": "laptop"})
    assert (f["asset_id"], f["severity"], f["attack"], f["evidence"]["other_host"]) == ("web", "HIGH", "T1190", "laptop") and "from 10.0.0.66" in f["title"]


def test_an_alert_on_outgoing_traffic_is_filed_against_the_sender_and_an_unknown_one_stays_with_the_sensor():
    out = sensor_alerts.ids_finding(ids(src_ip="10.0.0.5", dest_ip="203.0.113.9"), {"10.0.0.5": "web"})
    assert out["asset_id"] == "web" and "to 203.0.113.9" in out["title"] and out["observable_key"]
    assert sensor_alerts.ids_finding(ids(), {})["asset_id"] == "sensor"


@pytest.mark.parametrize(("priority", "severity"), [("Critical", "CRITICAL"), ("Error", "HIGH"), ("Warning", "MEDIUM"), ("Debug", "INFO")])
def test_a_runtime_alert_names_its_own_machine(priority, severity):
    r = {"host_id": "sensor", "hostname": "Web-1", "rule": "Terminal shell in container", "priority": priority, "subject": "bash", "container": "shop",
         "account": "root", "output": "o", "techniques": "T1059", "n": 1, "first": NOW, "last": NOW, "ingested": NOW}
    f = sensor_alerts.runtime_finding(r, {"web-1": "host-web"})
    assert (f["asset_id"], f["severity"], f["rule_id"]) == ("host-web", severity, "falco.terminal-shell-in-container")


# ------------------------------------------------------- over a database --
@pytest.fixture
def pg():
    from psycopg.types.json import Jsonb
    conn = db.connect(os.environ["INTEL_TEST_DSN"])
    with conn.cursor() as c:                 # temporary tables hide the real ones and go with the connection
        c.execute("CREATE TEMP TABLE assets (host_id text PRIMARY KEY, hostname text, ip text, last_seen timestamptz)")
        c.execute("CREATE TEMP TABLE findings (id bigserial PRIMARY KEY, asset_id text, domain text NOT NULL, rule_id text, title text, description text, "
                  "severity text, cve_id text, port int, proto text, evidence jsonb, first_seen timestamptz DEFAULT now(), last_seen timestamptz, "
                  "fingerprint text UNIQUE, source_tool text, raw_ref text, dedup_key text, observable_key text, triage_status text DEFAULT 'open')")
        c.execute("CREATE TEMP TABLE telemetry_raw (event_id uuid DEFAULT gen_random_uuid(), kind text, host_id text, agent_id text DEFAULT 'a', "
                  "collected_at timestamptz DEFAULT now(), ingested_at timestamptz DEFAULT now(), payload jsonb)")
        c.execute("CREATE TEMP TABLE watchlist (value text PRIMARY KEY, type text, severity text DEFAULT 'high', reason text, enabled boolean DEFAULT true, "
                  "expires_at timestamptz, added_by text)")
        c.execute("CREATE TEMP TABLE incidents (id bigserial PRIMARY KEY, status text, updated_at timestamptz DEFAULT now())")
        c.execute("CREATE TEMP TABLE case_observables (incident_id bigint, type text, value text, note text, is_ioc boolean)")
        c.execute("CREATE TEMP TABLE ioc_sightings (indicator text, type text, finding_id bigint, asset_id text, source text, seen_at timestamptz)")
        c.execute("CREATE TEMP TABLE detection_rules (id bigserial PRIMARY KEY, name text, severity text, technique text, sigma text, enabled boolean DEFAULT true, "
                  "state text DEFAULT 'waiting', state_why text, checked_at timestamptz)")
        c.execute("CREATE TEMP TABLE rule_overrides (file text PRIMARY KEY, enabled boolean, level text)")
        c.execute(indicators.DDL.replace("CREATE TABLE IF NOT EXISTS", "CREATE TEMP TABLE"))
    db.ensure(conn)

    def send(kind, host, days_ago=0, **payload):
        conn.execute("INSERT INTO telemetry_raw (kind, host_id, payload, collected_at, ingested_at) "
                     "VALUES (%s, %s, %s, now() - %s * interval '1 day', now() - %s * interval '1 day')", (kind, host, Jsonb(payload), days_ago, days_ago))
    conn.send = send
    conn.all = lambda sql, *a: conn.execute(sql, a).fetchall()
    yield conn
    conn.close()


@needs_db
def test_misp_withdraws_an_indicator_and_an_outage_keeps_the_list(pg, monkeypatch):
    monkeypatch.setenv("MISP_URL", "http://m")
    monkeypatch.setenv("MISP_API_KEY", "k")
    row = {"type": "ip-dst", "threat_level": "high", "event_info": "e", "tags": []}
    answers = [[{**row, "value": "203.0.113.1"}, {**row, "value": "203.0.113.2"}], httpx.ConnectError("down"), [{**row, "value": "203.0.113.2"}]]

    def fetch(*_):
        a = answers.pop(0)
        if isinstance(a, Exception):
            raise a
        return a
    monkeypatch.setattr(indicators, "fetch_misp", fetch)
    lists = []
    for _ in range(3):
        monkeypatch.setattr(indicators, "_next_fetch", 0.0)
        lists.append(set(indicators.load(pg)))
    assert lists == [{"203.0.113.1", "203.0.113.2"}] * 2 + [{"203.0.113.2"}]          # and never the demonstration list


@needs_db
def test_a_watched_name_is_found_in_the_past_on_the_machine_that_asked_for_it(pg, monkeypatch):
    monkeypatch.delenv("MISP_URL", raising=False)
    monkeypatch.setattr(ioc, "_known", None)
    pg.send("traffic_metadata", "sensor", 12, **{"log": "dns", "query": "login.bad.example", "id.orig_h": "10.0.0.5"})
    pg.send("network_flow", "h", remote_ip="203.0.113.200", remote_port=443)
    hosts = {"10.0.0.5": "laptop"}
    assert ioc.run(pg, pg, "15 minutes", hosts) == 0
    pg.execute("INSERT INTO watchlist (value, type, reason) VALUES ('bad.example', 'domain', 'phishing wave')")
    pg.execute("INSERT INTO watchlist (value, type, expires_at) VALUES ('203.0.113.200', 'ip', now() - interval '1 day')")          # ran out
    assert ioc.run(pg, pg, "15 minutes", hosts) == 1
    [f] = pg.all("SELECT * FROM findings")
    assert (f["asset_id"], f["source_tool"], f["rule_id"]) == ("laptop", "watchlist", "ioc.bad.example") and "phishing wave" in f["title"]
    ioc.run(pg, pg, "15 minutes", hosts)
    assert len(pg.all("SELECT 1 FROM ioc_sightings")) == 1 and pg.all("SELECT asset_id, finding_id FROM ioc_sightings") == [{"asset_id": "laptop", "finding_id": f["id"]}]


@needs_db
def test_what_an_analyst_marked_in_a_case_is_watched_until_long_after_it_closed(pg, monkeypatch):
    monkeypatch.delenv("MISP_URL", raising=False)
    for status, days, value in (("open", 400, "203.0.113.50"), ("closed", 10, "203.0.113.51"), ("closed", 120, "203.0.113.52")):
        [i] = pg.all("INSERT INTO incidents (status, updated_at) VALUES (%s, now() - make_interval(days => %s)) RETURNING id", status, days)
        pg.execute("INSERT INTO case_observables VALUES (%s, 'ip', %s, NULL, true)", (i["id"], value))
    got = indicators.load(pg)
    assert {"203.0.113.50", "203.0.113.51"} <= got.keys() and "203.0.113.52" not in got and got["203.0.113.50"]["source"] == "case"


@needs_db
def test_one_source_that_sweeps_the_network_is_not_a_thousand_findings(pg):
    for i in range(60):
        pg.send("ids_alert", "sensor", signature="scan", signature_id=7, severity=2, src_ip=f"198.18.0.{i + 1}", dest_ip="10.0.0.5", dest_port=22)
    sensor_alerts.run(pg, pg, "1 hour", {"10.0.0.5": "web"})
    rows = pg.all("SELECT asset_id, title, evidence FROM findings")
    assert len(rows) == sensor_alerts.PER_RULE + 1 and {r["asset_id"] for r in rows} == {"web"}
    assert sum(r["evidence"]["events"] for r in rows) == 60


@needs_db
def test_the_inventory_shows_the_address_in_use_now(pg):
    pg.execute("INSERT INTO assets VALUES ('web', 'web', '10.0.0.4')")
    pg.send("network_flow", "web", 0.9, local_ip="10.0.0.4")
    pg.send("network_flow", "web", local_ip="fd00::9")
    pg.send("network_flow", "web", local_ip="10.0.0.77")
    sensor_alerts.keep_addresses(pg, db.hosts_by_address(pg))
    assert pg.all("SELECT ip FROM assets") == [{"ip": "10.0.0.77"}]


@needs_db
def test_a_site_rule_runs_or_says_why_not_and_a_shipped_one_can_be_switched_off(pg, monkeypatch):
    from pathlib import Path
    monkeypatch.setattr(site_rules, "_cache", {"key": None, "rules": (), "base": None, "off": frozenset(), "states": []})
    good = "logsource: {category: process_creation, product: linux}\ndetection: {s: {CommandLine|contains: xmrig}, condition: s}"
    pg.execute("INSERT INTO detection_rules (name, severity, sigma) VALUES ('Miner', 'high', %s), ('Broken', 'high', 'detection: 3')", (good,))
    pg.execute("INSERT INTO rule_overrides VALUES ('a.yml', false, NULL)")
    base = ({"file": "a.yml", "meta": {}}, {"file": "b.yml", "meta": {}})
    got = site_rules.effective(pg, base, Path("."))
    assert [r["file"] for r in got] == ["b.yml", "site/1"] and site_rules.switched_off() == {"a.yml"}
    assert site_rules.effective(pg, base, Path(".")) is got                                   # nothing changed: nothing compiled again
    states = pg.all("SELECT name, state, state_why FROM detection_rules ORDER BY id")
    assert states[0]["state"] == "running" and states[1]["state"] == "cannot run" and "detection" in states[1]["state_why"]

