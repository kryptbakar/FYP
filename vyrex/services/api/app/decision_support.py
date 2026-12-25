"""FR-RSP-05: decision support before anyone acts.

(a) Fix-first plan. For one host, the open CVE findings that have a distro fix are grouped
    into upgrade commands, one per source package (glibc's libc6 and libc-bin go in one
    command, because one upgrade fixes both). Each command's share is the predicted
    exploitation risk it removes, divided by all the removable risk on the host, so the
    shares sum to 100% and the list, sorted by share, is the fewest commands that remove
    the most risk. Predicted risk of a CVE: 1.0 if CISA lists it as exploited, else the
    exploit model's probability (exploit_pred). A CVE that several packages carry counts
    once per command. Risk that no command can remove (no fix yet, or no score) is
    reported beside the plan, never folded into the shares.

(b) Blast radius. Before a containment action is approved, list what it would interrupt,
    from the host's latest snapshot: listening services (osquery listening_ports, joined
    to process names by pid), connections (network_flow), logged-in users (osquery
    logged_in_users) and processes. Isolating a host interrupts all of them; killing a
    process, the services it listens on and its own entry; disabling a user, their
    sessions and processes and the services those processes listen on; quarantining a
    file, the processes whose command line names it. With no snapshot the preview says so,
    rather than showing an empty and therefore reassuring list.

The two builders are pure functions over plain rows, so the arithmetic is tested without a
database; `latest_snapshot` is the only part that reads telemetry (TimescaleDB).
"""
from __future__ import annotations

import shlex
from collections import defaultdict
from datetime import timedelta

import psycopg
from psycopg.rows import dict_row

from .config import settings

FLOW_WINDOW = timedelta(hours=24)        # connections seen this long before the latest event


# --------------------------------------------------------------------- (a) fix-first plan ---
def predicted_risk(f: dict) -> float | None:
    if f.get("kev") or f.get("exploit_pred_basis") == "known_exploited":
        return 1.0
    p = f.get("exploit_pred")
    return float(p) if p is not None else None


def _fix(f: dict) -> tuple[str | None, str | None, str]:
    """(fixed_version, source_package, release) for a finding, from the distro matcher's
    verdict (evidence.distro) or a scanner's fixed_version (evidence.fixed_version)."""
    ev = f.get("evidence") or {}
    d = ev.get("distro") or {}
    if d.get("verdict") == "vulnerable" and d.get("fixed_version"):
        return d["fixed_version"], d.get("source_package") or f.get("package_name"), d.get("release") or ""
    if ev.get("fixed_version"):
        return ev["fixed_version"], f.get("package_name"), d.get("release") or ""
    return None, None, d.get("release") or ""


def _command(release: str, packages: list[str]) -> str:
    pk = " ".join(shlex.quote(p) for p in sorted(packages))
    if release.split(":")[0] in ("rhel", "rocky", "alma", "centos", "fedora", "amzn"):
        return f"dnf upgrade -y {pk}"
    return f"apt-get install -y --only-upgrade {pk}"


def fix_first_plan(findings: list[dict]) -> dict:
    groups: dict[str, dict] = {}
    unfixable, unscored = defaultdict(float), []
    for f in findings:
        if not f.get("cve_id"):
            continue
        p = predicted_risk(f)
        fixed, src, release = _fix(f)
        if p is None:
            unscored.append(f["cve_id"])
            continue
        if not fixed:
            unfixable[f["cve_id"]] = max(unfixable[f["cve_id"]], p)
            continue
        g = groups.setdefault(src, {"source_package": src, "release": release, "packages": set(),
                                    "fixed_versions": set(), "cves": {}})
        g["packages"].add(f.get("package_name") or src)
        g["fixed_versions"].add(fixed)
        g["cves"][f["cve_id"]] = max(g["cves"].get(f["cve_id"], 0.0), p)

    total = sum(sum(g["cves"].values()) for g in groups.values())
    commands = []
    for g in groups.values():
        risk = sum(g["cves"].values())
        top = sorted(g["cves"].items(), key=lambda kv: -kv[1])
        commands.append({
            "command": _command(g["release"], list(g["packages"])),
            "source_package": g["source_package"], "packages": sorted(g["packages"]),
            "fixed_versions": sorted(g["fixed_versions"]), "cves": len(g["cves"]),
            "kev_cves": sum(1 for _, p in top if p >= 1.0),
            "top_cves": [c for c, _ in top[:5]],
            "risk": round(risk, 4), "share": risk / total if total else 0.0})
    commands.sort(key=lambda c: (-c["risk"], c["source_package"]))
    cum = 0.0
    for c in commands:
        cum += c["share"]
        c["cumulative"] = round(min(cum, 1.0), 4)
        c["share"] = round(c["share"], 4)
    need80 = next((i + 1 for i, c in enumerate(commands) if c["cumulative"] >= 0.8), len(commands))
    unfix = sum(unfixable.values())
    return {"commands": commands, "removable_risk": round(total, 4),
            "commands_for_80pct": need80 if commands else 0,
            "not_removable": {"risk": round(unfix, 4), "cves": len(unfixable),
                              "share_of_all_risk": round(unfix / (unfix + total), 4) if unfix + total else 0.0},
            "unscored_cves": sorted(set(unscored))}


# ----------------------------------------------------------------------- (b) blast radius ---
def _changes_to_reach(changes: list[tuple], share: float) -> int:
    """How many host changes, taken in this order, remove `share` of the predicted risk."""
    total, cum = sum(c[0] for c in changes), 0.0
    for i, c in enumerate(changes, 1):
        cum += c[0]
        if cum >= share * total - 1e-9:
            return i
    return len(changes)


def fleet_plan(findings: list[dict], assets: dict[str, dict], max_jobs: int = 50) -> dict:
    """The whole site as jobs: one job is one source package upgraded on every host that needs
    it, the way a team really patches. `findings` also carry asset_id and cvss_score."""
    by_host: dict[str, list[dict]] = defaultdict(list)
    for f in findings:
        if f.get("asset_id"):
            by_host[f["asset_id"]].append(f)
    jobs: dict[tuple[str, str], dict] = {}
    changes, blocked, unscored = [], 0.0, set()
    for host, rows in by_host.items():
        plan = fix_first_plan(rows)
        blocked += plan["not_removable"]["risk"]
        unscored |= set(plan["unscored_cves"])
        cvss: dict[str, float] = defaultdict(float)
        for f in rows:
            _, src, _ = _fix(f)
            if src:
                cvss[src] = max(cvss[src], float(f.get("cvss_score") or 0))
        for c in plan["commands"]:
            j = jobs.setdefault((c["source_package"], c["command"].split()[0]), {
                "source_package": c["source_package"], "risk": 0.0, "hosts": [], "kev": False, "cves": set(), "commands": set()})
            j["risk"] += c["risk"]
            j["kev"] |= c["kev_cves"] > 0
            j["cves"] |= set(c["top_cves"])
            j["commands"].add(c["command"])
            j["hosts"].append({"host_id": host, "risk": c["risk"], "command": c["command"],
                               "criticality": (assets.get(host) or {}).get("criticality"),
                               "internet_exposed": (assets.get(host) or {}).get("internet_exposed")})
            changes.append((c["risk"], cvss[c["source_package"]], host, c["source_package"]))
    total = sum(j["risk"] for j in jobs.values())
    ordered = sorted(jobs.values(), key=lambda j: (-j["risk"], j["source_package"]))
    cum, need80 = 0.0, 0
    for i, j in enumerate(ordered, 1):
        cum += j["risk"]
        j["share"] = round(j["risk"] / total, 4) if total else 0.0
        j["cumulative"] = round(min(cum / total, 1.0), 4) if total else 0.0
        if not need80 and total and cum >= 0.8 * total - 1e-9:
            need80 = i
        j["risk"] = round(j["risk"], 4)
        j["host_count"] = len(j["hosts"])
        j["hosts"].sort(key=lambda h: (-(float(h["criticality"] or 0)), -h["risk"], h["host_id"]))
        j["top_cves"] = sorted(j.pop("cves"))[:5]
        j["commands"] = sorted(j["commands"])
    ours = sorted(changes, key=lambda c: (-c[0], c[2], c[3]))
    by_cvss = sorted(changes, key=lambda c: (-c[1], c[2], c[3]))
    return {"jobs": ordered[:max_jobs], "jobs_total": len(ordered), "jobs_for_80pct": need80,
            "host_changes_total": len(changes), "removable_risk": round(total, 4), "not_removable_risk": round(blocked, 4),
            "unscored_cves": len(unscored),
            "host_changes_for_80pct": {"this_order": _changes_to_reach(ours, 0.8), "highest_cvss_first": _changes_to_reach(by_cvss, 0.8)},
            "note": "Risk is the summed exploitation forecast of the CVEs each upgrade removes. It orders work; it is not a "
                    "probability that the site is breached."}


def dependents(host: str, edges: dict[tuple[str, str, int], dict], assets: dict[str, dict]) -> dict:
    """D4 over history: who used this host, and who would notice it missing. `edges` is
    exposure.observe(...).edges: (client, server, port) -> observations."""
    def side(mine: int, other: int) -> list[dict]:
        out: dict[str, dict] = {}
        for key, e in edges.items():
            if key[mine] != host:
                continue
            o = out.setdefault(key[other], {"host_id": key[other], "ports": set(), "observations": 0, "last_seen": None})
            o["ports"].add(key[2])
            o["observations"] += e["observations"]
            if e["last_seen"] and (o["last_seen"] is None or e["last_seen"] > o["last_seen"]):
                o["last_seen"] = e["last_seen"]
        rows = [{**o, "ports": sorted(o["ports"]), "criticality": (assets.get(o["host_id"]) or {}).get("criticality"),
                 "business_service": (assets.get(o["host_id"]) or {}).get("business_service")} for o in out.values()]
        return sorted(rows, key=lambda r: (-float(r["criticality"] or 0), -r["observations"], r["host_id"]))
    clients: dict[str, set[str]] = defaultdict(set)
    for (u, v, _p) in edges:
        clients[v].add(u)
    seen, frontier = {host}, [host]
    while frontier:
        frontier = [c for h in frontier for c in clients[h] if c not in seen and not seen.add(c)]
    direct = side(1, 0)
    return {"used_by": direct, "uses": side(0, 1),
            "indirectly_affected": sorted(seen - {host} - {d["host_id"] for d in direct})}


def blast_radius(action_type: str, params: dict, snap: dict | None) -> dict:
    if not snap or not any(snap.get(k) for k in ("services", "connections", "users", "processes")):
        return {"snapshot": None, "complete": False,
                "note": "No recent snapshot of this host: what the action would interrupt is unknown."}
    procs = {str(p.get("pid")): p for p in snap.get("processes", [])}
    services = [dict(s, process=(procs.get(str(s.get("pid"))) or {}).get("name"))
                for s in snap.get("services", [])]
    conns, users, plist = snap.get("connections", []), snap.get("users", []), snap.get("processes", [])
    params = params or {}

    if action_type == "network_isolate":
        hit = {"services": services, "connections": conns, "users": users, "processes": []}
        why = "isolation cuts every network path, so every listening service, connection and remote session is interrupted"
    elif action_type == "process_kill":
        pid, name = str(params.get("pid") or ""), params.get("name") or params.get("process")
        mine = [p for p in plist if (pid and str(p.get("pid")) == pid) or (name and p.get("name") == name)]
        pids = {str(p.get("pid")) for p in mine} | ({pid} if pid else set())
        hit = {"services": [s for s in services if str(s.get("pid")) in pids or (name and s["process"] == name)],
               "connections": [c for c in conns if c.get("pid") is not None and str(c["pid"]) in pids],
               "users": [], "processes": mine}
        why = "killing the process stops the services it listens on"
    elif action_type == "user_disable":
        u = params.get("user") or params.get("username")
        mine = [p for p in plist if p.get("user") == u]
        pids = {str(p.get("pid")) for p in mine}
        hit = {"services": [s for s in services if str(s.get("pid")) in pids],
               "connections": [c for c in conns if c.get("pid") is not None and str(c["pid"]) in pids],
               "users": [x for x in users if x.get("user") == u], "processes": mine}
        why = "disabling the account ends its sessions and the processes it runs"
    elif action_type == "file_quarantine":
        path = params.get("path") or ""
        mine = [p for p in plist if path and path in (p.get("cmdline") or p.get("path") or "")]
        pids = {str(p.get("pid")) for p in mine}
        hit = {"services": [s for s in services if str(s.get("pid")) in pids],
               "connections": [], "users": [], "processes": mine}
        why = "processes started from the file lose it; services they provide may fail"
    else:
        return {"snapshot": snap.get("taken_at"), "complete": False,
                "note": f"No blast-radius model for action type {action_type!r}."}
    return {"snapshot": snap.get("taken_at"), "complete": True, "why": why,
            "counts": {k: len(v) for k, v in hit.items()},
            "of": {"services": len(services), "connections": len(conns), "users": len(users),
                   "processes": len(plist)}} | hit


def latest_snapshot(host_id: str, dsn: str | None = None) -> dict | None:
    """The host's latest osquery snapshot of listening ports and logged-in users, plus the
    processes and flows seen in the 24 h before its latest event. None without telemetry."""
    dsn = dsn or settings.timescale_dsn
    if not dsn:
        return None
    with psycopg.connect(dsn, connect_timeout=5, row_factory=dict_row) as c:
        last = c.execute("SELECT max(ingested_at) AS t FROM telemetry_raw WHERE host_id=%s",
                         (host_id,)).fetchone()["t"]
        if last is None:                    # an action names the AGENT; find its host
            row = c.execute("""SELECT host_id, ingested_at AS t FROM telemetry_raw WHERE agent_id=%s
                               ORDER BY ingested_at DESC LIMIT 1""", (host_id,)).fetchone()
            if row is None:
                return None
            host_id, last = row["host_id"], row["t"]

        def query(name: str) -> list[dict]:
            snap = c.execute(
                """SELECT payload->>'snapshot' AS s FROM telemetry_raw
                    WHERE host_id=%s AND kind='osquery_result' AND payload->>'query_name'=%s
                    ORDER BY ingested_at DESC LIMIT 1""", (host_id, name)).fetchone()
            if not snap:
                return []
            return [r["c"] for r in c.execute(
                """SELECT payload->'columns' AS c FROM telemetry_raw
                    WHERE host_id=%s AND kind='osquery_result' AND payload->>'query_name'=%s
                      AND payload->>'snapshot' IS NOT DISTINCT FROM %s""",
                (host_id, name, snap["s"])).fetchall()]

        def recent(kind: str) -> list[dict]:
            return [r["p"] for r in c.execute(
                """SELECT payload AS p FROM telemetry_raw WHERE host_id=%s AND kind=%s
                      AND ingested_at > %s ORDER BY ingested_at DESC LIMIT 500""",
                (host_id, kind, last - FLOW_WINDOW)).fetchall()]

        procs: dict[str, dict] = {}
        for p in recent("process_event"):                       # newest first: keep the latest
            if p.get("action") not in ("exit",) and str(p.get("pid")) not in procs:
                procs[str(p.get("pid"))] = {k: p.get(k) for k in ("pid", "name", "user", "cmdline")}
        conns, seen = [], set()
        for f in recent("network_flow"):
            key = (f.get("remote_ip"), f.get("remote_port"), f.get("local_port"), f.get("proto"))
            if key not in seen:
                seen.add(key)
                conns.append({k: f.get(k) for k in ("remote_ip", "remote_port", "local_port",
                                                     "proto", "direction", "pid")})
        return {"host_id": host_id, "taken_at": last.isoformat(),
                "services": [s for s in query("listening_ports") if s.get("port") is not None],
                "users": [u for u in query("logged_in_users") if u.get("user")],
                "connections": conns, "processes": list(procs.values())}
