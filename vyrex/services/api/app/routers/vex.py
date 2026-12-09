"""Evidence-backed OpenVEX per host (innovation A2).

One OpenVEX v0.2.0 document per asset, one statement per open package CVE finding, with the
status taken from what the agent actually observed running (enrichment writes the tier and
its observation window into the finding's evidence):

  affected             the package's code is loaded by a running process (a ghost always is)
  not_affected         installed, and loaded by NO process in every runtime snapshot of a full
                       observation window (justification vulnerable_code_not_in_execute_path)
  under_investigation  anything less: not observed, or not loaded but over too short a window

The claim is deliberately narrow, and the impact statement says so. "Loaded" does not mean
the vulnerable function is reached, and "not loaded" is an observation over a window, not
proof: a monthly job may load the library later.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query

from .. import db

router = APIRouter(tags=["vex"])

CONTEXT = "https://openvex.dev/ns/v0.2.0"
STATUSES = {"not_affected", "affected", "fixed", "under_investigation"}
JUSTIFICATIONS = {"component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
                  "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"}
OPEN = "COALESCE(triage_status,'open') NOT IN ('false_positive','risk_accepted','mitigated','resolved')"


def purl(os_name: str | None, package: str, version: str | None) -> str:
    o = (os_name or "").lower()
    ns = "ubuntu" if "ubuntu" in o else "debian" if "debian" in o else None
    v = f"@{version}" if version else ""
    return f"pkg:deb/{ns}/{package}{v}" if ns else f"pkg:generic/{package}{v}"


def statement(f: dict, os_name: str | None, min_snapshots: int) -> dict:
    rt = (f.get("evidence") or {}).get("runtime") or {}
    win = rt.get("window") or {}
    base = {"vulnerability": {"name": f["cve_id"]},
            "products": [{"@id": purl(os_name, f["package_name"], f.get("package_version"))}]}
    if rt.get("ghost"):
        procs = sorted({p.get("comm", "?") for p in rt.get("processes") or []})
        return {**base, "status": "affected",
                "impact_statement": f"Fixed on disk ({rt.get('on_disk')}) but still running in memory as "
                                    f"{rt.get('in_memory')} in: {', '.join(procs)}.",
                "action_statement": "Restart the listed processes (VYREX service_restart)."}
    tier = f.get("runtime_tier") or rt.get("tier")
    if tier in ("loaded", "listening"):
        comms = ", ".join(rt.get("comms") or []) or "a running process"
        ports = rt.get("ports") or []
        return {**base, "status": "affected",
                "impact_statement": f"Loaded by {comms}" + (f", listening on {', '.join(map(str, ports))}" if ports else "")
                                    + ". Loaded does not mean the vulnerable function is reached.",
                "action_statement": "Upgrade the package to a fixed version, then restart the processes that load it."}
    if tier == "installed" and win.get("snapshots", 0) >= min_snapshots and win.get("loaded_in", 1) == 0:
        return {**base, "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
                "impact_statement": f"Not loaded by any process in {win['snapshots']} runtime snapshots over "
                                    f"{win.get('days')} days (since {win.get('since')}), VYREX agent. An "
                                    "observation over that window, not proof: a later job may load it."}
    why = ("no runtime observation for this host" if not tier else
           f"not loaded in the latest snapshot, but observed over only {win.get('snapshots', 0)} snapshot(s)"
           f" (needs {min_snapshots})" if tier == "installed" else "runtime state unknown")
    return {**base, "status": "under_investigation", "impact_statement": f"Runtime evidence insufficient: {why}."}


def document(asset: dict, findings: list[dict], min_snapshots: int, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    ts = now.isoformat(timespec="seconds").replace("+00:00", "Z")
    seen, statements = set(), []
    for f in findings:
        key = (f["cve_id"], f["package_name"], f.get("package_version"))
        if key in seen or not f.get("cve_id") or not f.get("package_name"):
            continue
        seen.add(key)
        statements.append({**statement(f, asset.get("os"), min_snapshots), "timestamp": ts})
    return {"@context": CONTEXT,
            "@id": f"https://vyrex.local/vex/{asset['host_id']}/{now.strftime('%Y%m%dT%H%M%SZ')}",
            "author": "VYREX (runtime-evidence VEX)", "role": "Document Creator",
            "timestamp": ts, "version": 1, "tooling": "VYREX agent runtime collector + enrichment",
            "statements": statements}


@router.get("/assets/{host_id}/openvex", summary="A2: OpenVEX for a host, statuses from observed runtime evidence")
async def openvex(host_id: str,
                  min_snapshots: Annotated[int, Query(ge=1, le=10000, description="snapshots needed for not_affected")] = 140
                  ) -> dict:
    asset = await db.fetch_one("SELECT host_id, os FROM assets WHERE host_id = %(h)s", {"h": host_id})
    if not asset:
        raise HTTPException(404, "unknown asset")
    findings = await db.fetch(
        f"""SELECT cve_id, package_name, package_version, runtime_tier, evidence, rule_id
            FROM findings WHERE asset_id = %(h)s AND domain = 'application' AND cve_id IS NOT NULL
              AND package_name IS NOT NULL AND {OPEN}
            ORDER BY (rule_id LIKE 'runtime/ghost%%') DESC, cve_id""", {"h": host_id})
    return document(asset, findings, min_snapshots)
