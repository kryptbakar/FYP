"""Crown-jewel exposure paths (A5, app/exposure.py + routers/exposure.py).

The minimum cut is checked three ways: a graph small enough to solve by hand, brute force over
every subset of fixes on random graphs, and re-running reachability with the cut applied.
"""
from __future__ import annotations

import itertools
import random

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import db, exposure as X, schema
from app.config import settings
from app.routers import exposure as R


def finding(host, pkg, cve="CVE-2099-1", pct=0.99, cvss=5.0, port=443, fixed="2.0", kev=False, tier="listening", ghost=False):
    return {"asset_id": host, "cve_id": cve, "package_name": pkg, "cvss_score": cvss, "kev": kev,
            "exploit_pred_pct": pct, "exploit_pred_basis": None, "runtime_tier": tier, "port": None,
            "evidence": {"distro": {"source_package": pkg, "release": "ubuntu:22.04", "fixed_version": fixed},
                         "fixed_version": fixed, "runtime": {"ports": [port] if port else [], "ghost": ghost}}}


def flow(client, server, port=443):
    """The client's own record of one connection, as the agent reports it."""
    return {"host_id": client, "direction": "outbound", "local_ip": ip(client), "local_port": None,
            "remote_ip": ip(server), "remote_port": port, "proto": "tcp", "count": 1, "last_seen": None}


def ip(h):
    return f"10.0.0.{ord(h[0]) - 96}"


def asset(h, crit=0.5, exposed=False):
    return {"host_id": h, "hostname": h, "ip": ip(h), "criticality": crit, "internet_exposed": exposed}


# a (internet) reaches d (crown jewel) through b and through c: a diamond.
DIAMOND = [asset("a", exposed=True), asset("b"), asset("c"), asset("d", 0.9)]
DFLOWS = [flow("a", "b"), flow("a", "c"), flow("b", "d"), flow("c", "d")]


def test_the_cut_is_the_shared_vertex_when_one_package_ends_every_path():
    f = [finding("a", "nginx"), finding("b", "x", cvss=9.8), finding("c", "y", cvss=9.8), finding("d", "db")]
    out = X.analyse(DIAMOND, DFLOWS, f)
    cut = out["minimum_cut"]
    assert out["status"] == "paths_found" and cut["count"] == 1 and cut["verified"]
    assert cut["fixes"][0]["host_id"] == "a"                       # nearest the entry
    assert [x["host_id"] for x in cut["equally_small_alternative"]] == ["d"]
    assert {tuple(p["hosts"]) for p in out["paths"]} == {("a", "b", "d"), ("a", "c", "d")}
    # by hand: highest CVSS first fixes x and y (both 9.8), and that ends every path in 2
    assert out["comparison"]["cvss_order_all_findings"]["fixes_until_cut"] == 2


def test_two_open_packages_on_one_service_must_both_be_fixed():
    f = [finding("a", "nginx"), finding("a", "openssl"), finding("a", "php"), finding("b", "x"), finding("c", "y"),
         finding("d", "db"), finding("d", "lib")]
    cut = X.analyse(DIAMOND, DFLOWS, f)["minimum_cut"]
    assert cut["count"] == 2                                       # a needs 3, b+c needs 2, d needs 2


def test_a_flaw_with_no_released_fix_is_avoided_and_then_reported_as_mitigate():
    f = [finding("a", "nginx", fixed=None), finding("b", "x"), finding("c", "y"), finding("d", "db", fixed=None)]
    cut = X.analyse(DIAMOND, DFLOWS, f)["minimum_cut"]
    assert cut["count"] == 2 and not cut["mitigate"]               # b and c, though a alone is "smaller"
    f = [finding(h, "p", fixed=None) for h in "abcd"]
    cut = X.analyse(DIAMOND, DFLOWS, f)["minimum_cut"]
    assert cut["count"] == 0 and len(cut["mitigate"]) == 1 and not cut["cuts_all_paths_by_upgrades_alone"]


def test_a_vulnerable_library_on_another_port_does_not_open_the_step():
    f = [finding("a", "nginx"), finding("b", "x", port=8080), finding("c", "y"), finding("d", "db")]
    out = X.analyse(DIAMOND, DFLOWS, f)
    assert [p["hosts"] for p in out["paths"]] == [["a", "c", "d"]]


def test_missing_data_is_not_available_and_never_safe():
    out = X.analyse([asset("a")], [], [])
    assert out["status"] == "not_available" and len(out["missing"]) == 4 and out["minimum_cut"] is None
    out = X.analyse(DIAMOND, DFLOWS, [finding("d", "db", pct=0.99), finding("a", "nginx", pct=0.1)])
    assert out["status"] == "no_path_found" and "not proof" in out["note"]


def test_a_server_reporting_its_client_does_not_reverse_the_edge():
    listen = {"host_id": "b", "direction": "inbound", "local_ip": "0.0.0.0", "local_port": 443, "remote_ip": "0.0.0.0",
              "remote_port": 0}
    seen_by_server = {"host_id": "b", "direction": "outbound", "local_ip": ip("b"), "local_port": 443,
                      "remote_ip": ip("a"), "remote_port": 51000, "count": 3}
    obs = X.observe([listen, seen_by_server], DIAMOND)
    assert list(obs.edges) == [("a", "b", 443)]


def test_an_address_claimed_by_two_hosts_names_neither():
    twice = [asset("a"), asset("b") | {"ip": ip("a")}]
    index, ambiguous = X.ip_index([], twice)
    assert index == {} and ambiguous == {ip("a")}


def random_world(rng):
    hosts = "abcdef"[:rng.randint(3, 6)]
    assets = [asset(h, 0.9 if h == hosts[-1] else 0.5, h == hosts[0]) for h in hosts]
    flows = [flow(u, v) for u, v in itertools.permutations(hosts, 2) if rng.random() < 0.45]
    findings = [finding(h, f"p{i}", fixed=rng.choice(["2", "2", "2", None])) for h in hosts for i in range(rng.randint(0, 2))]
    return assets, flows, findings


def test_the_cut_matches_brute_force_on_random_graphs():
    rng, solved = random.Random(20261225), 0
    for _ in range(400):
        assets, flows, findings = random_world(rng)
        obs = X.observe(flows, assets)
        g = X.AttackGraph(obs.edges, [X.weakness(f) for f in findings], {assets[0]["host_id"]}, {assets[-1]["host_id"]})
        if not g.steps:
            assert not g.connected()
            continue
        solved += 1
        cut = g.min_cut()
        chosen = set(cut["fixes"]) | set(cut["mitigate"])
        assert not g.connected(chosen)
        assert all(g.connected(chosen - {f}) for f in chosen)       # nothing in it is wasted
        units = sorted(g.on_path_fixes())
        best = min(((sum(not f.fixable for f in c), sum(f.fixable for f in c))
                    for n in range(len(units) + 1) for c in itertools.combinations(units, n)
                    if not g.connected(set(c))))
        assert (len(cut["mitigate"]), len(cut["fixes"])) == best    # fewest unfixable first, then fewest fixes
    assert solved > 100


def test_the_strongest_paths_match_full_enumeration():
    rng, compared = random.Random(7), 0
    for _ in range(150):
        assets, flows, findings = random_world(rng)
        for f in findings:
            f["exploit_pred_pct"] = rng.choice([0.91, 0.95, 0.99, 1.0])
        obs = X.observe(flows, assets)
        src, dst = assets[0]["host_id"], assets[-1]["host_id"]
        g = X.AttackGraph(obs.edges, [X.weakness(f) for f in findings], {src}, {dst})
        if not g.steps:
            continue
        mids, costs = [a["host_id"] for a in assets[1:-1]], []
        for n in range(len(mids) + 1):
            for m in itertools.permutations(mids, n):
                p = (X.ENTRY, src, *m, dst)
                if all(v in g.adj.get(u, {}) for u, v in zip(p, p[1:])):
                    costs.append(g._cost(p))
        got = [c for c, _ in g.k_paths(X.ENTRY, X.GOAL, 5)]
        assert got == pytest.approx(sorted(costs)[:5])
        compared += 1
    assert compared >= 30


# ------------------------------------------------------------------- through the real endpoint ---
def _has_db() -> bool:
    try:
        import psycopg
        psycopg.connect(settings.postgres_dsn, connect_timeout=2).close()
        return True
    except Exception:
        return False


@pytest.mark.skipif(not _has_db(), reason="no Postgres available")
def test_the_endpoint_reads_real_rows(monkeypatch):
    import psycopg
    from psycopg.types.json import Json
    schema.ensure_schema()
    monkeypatch.setattr(type(settings), "timescale_dsn", property(lambda s: s.postgres_dsn), raising=False)
    hosts = {h: f"exp-test-{h}" for h in "ad"}
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as c:
        made = c.execute("SELECT to_regclass('telemetry_raw')").fetchone()[0] is None
        c.execute("CREATE TABLE IF NOT EXISTS telemetry_raw (host_id text, kind text, payload jsonb, "
                  "ingested_at timestamptz DEFAULT now())")
        for col in ("criticality numeric", "internet_exposed boolean", "runtime_tier text", "cve_id text"):
            c.execute(f"ALTER TABLE {'assets' if col.startswith(('crit', 'int')) else 'findings'} ADD COLUMN IF NOT EXISTS {col}")
        try:
            for h, name in hosts.items():
                c.execute("INSERT INTO assets (host_id, hostname, ip, criticality, internet_exposed) VALUES (%s,%s,%s,%s,%s)",
                          (name, name, ip(h), 0.9 if h == "d" else 0.4, h == "a"))
                f = finding(name, "pkg-" + h)
                c.execute("INSERT INTO findings (domain, asset_id, title, severity, status, cve_id, package_name, cvss_score, "
                          "exploit_pred_pct, runtime_tier, evidence) VALUES ('system',%s,'t','high','open',%s,%s,5,0.99,'listening',%s)",
                          (name, f["cve_id"], f["package_name"], Json(f["evidence"])))
            p = {k: v for k, v in flow("a", "d").items() if k not in ("host_id", "count", "last_seen")}
            c.execute("INSERT INTO telemetry_raw (host_id, kind, payload) VALUES (%s,'network_flow',%s)", (hosts["a"], Json(p)))
            app = FastAPI()
            app.include_router(R.router)
            with TestClient(app) as t:
                body = t.get("/exposure/paths").json()
                assert body["available"] and body["status"] == "paths_found", body
                assert body["paths"][0]["hosts"] == [hosts["a"], hosts["d"]]
                assert body["minimum_cut"]["count"] == 1 and body["limits"]
                one = t.get(f"/exposure/hosts/{hosts['d']}/paths").json()
                assert one["reached_by"] == [hosts["a"]]
                assert t.get("/exposure/hosts/nope/paths").status_code == 404
                monkeypatch.setattr(R, "read_connections", lambda d: (_ for _ in ()).throw(psycopg.OperationalError("down")))
                down = t.get("/exposure/paths").json()
                assert down["available"] is False and down["minimum_cut"] is None
        finally:
            c.execute("DELETE FROM findings WHERE asset_id = ANY(%s)", (list(hosts.values()),))
            c.execute("DELETE FROM assets WHERE host_id = ANY(%s)", (list(hosts.values()),))
            if made:
                c.execute("DROP TABLE telemetry_raw")
