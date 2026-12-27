"""The three assessment domains, each turning host state into findings.

  application  package (name, version) -> matched CVEs (CVSS/EPSS/KEV enriched)
  system       rule-based host-hardening gaps (CIS-flavoured; full engine = Phase 4)
  network      exposed sensitive services + suspicious egress, from flow telemetry

Each finding carries a stable fingerprint so re-runs upsert rather than duplicate,
and an `evidence` blob so the finding is explainable (the composite risk score and
SHAP explanations come in Phase 5).
"""
from __future__ import annotations

import hashlib
import os
from collections import defaultdict
from typing import Any

from matcher import Matcher

# Ports we consider sensitive if exposed, and ports that suggest C2 / suspicious egress.
SENSITIVE_PORTS = {21, 23, 25, 110, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}
SUSPICIOUS_EGRESS = {4444, 1337, 31337, 6667, 9001, 12345}

INSECURE_PKGS = {"telnetd", "telnet", "inetutils-telnetd", "ftpd", "vsftpd", "proftpd",
                 "rsh-server", "rsh-client", "nis", "tftpd", "xinetd"}
FIREWALL_PKGS = {"nftables", "ufw", "iptables", "iptables-persistent", "firewalld"}


def _fp(*parts: Any) -> str:
    return hashlib.sha1("|".join(str(p) for p in parts).encode(), usedforsecurity=False).hexdigest()


def _observable_key(asset: str, remote_ip: str | None, remote_port: Any) -> str | None:
    """Identity of the THING OBSERVED, not the rule that fired.

    Must stay byte-identical to services/intel-enricher/db.py::observable_key — the two
    services are packaged separately and share no library, so the recipe is duplicated.
    Change one and you must change the other, or fusion silently stops clustering MISP
    and Sigma findings with the agent's.
    """
    if not remote_ip:
        return None
    return _fp(asset, "flow", remote_ip, remote_port if remote_port is not None else "")


# CVSS-from-text: when a matched CVE has no CVSS severity (NVD sometimes lags), estimate one
# from the description via impact keywords. A defensible, air-gap-clean stand-in for the
# cvss_score_prediction_model reference (no heavy NLP); flagged cvss_predicted so the UI is
# honest that it's an estimate, not an authoritative score.
_SEV_KEYWORDS = [
    (("remote code execution", "rce", "arbitrary code", "command injection",
      "deserialization", "unauthenticated"), "CRITICAL"),
    (("privilege escalation", "buffer overflow", "use-after-free", "out-of-bounds write",
      "sql injection", "authentication bypass", "type confusion"), "HIGH"),
    (("cross-site scripting", "xss", "csrf", "path traversal", "out-of-bounds read",
      "information disclosure", "denial of service", "dos", "open redirect"), "MEDIUM"),
]


def predict_severity(desc: str | None) -> str:
    d = (desc or "").lower()
    for kws, sev in _SEV_KEYWORDS:
        if any(k in d for k in kws):
            return sev
    return "MEDIUM"


def _finding(asset_id: str, domain: str, rule_id: str, title: str, severity: str, **kw) -> dict:
    source_tool = kw.get("source_tool", "agent")
    # dedup_key groups the SAME underlying issue across tools (Phase-F fusion); fingerprint is
    # per-tool (so e.g. agent + trivy both record a CVE -> consensus). Agent fingerprints keep
    # their original form (no source_tool prefix) so re-assess stays idempotent.
    dedup_key = kw.get("dedup_key") or _fp(asset_id, domain, kw.get("cve_id") or rule_id, kw.get("port"))
    fp_parts = [asset_id, domain, rule_id, kw.get("package_name"), kw.get("port")]
    if source_tool != "agent":
        fp_parts = [source_tool] + fp_parts
    f = {
        "asset_id": asset_id, "domain": domain, "rule_id": rule_id, "title": title,
        "severity": severity, "description": kw.get("description"),
        "cve_id": kw.get("cve_id"), "package_name": kw.get("package_name"),
        "package_version": kw.get("package_version"), "port": kw.get("port"),
        "proto": kw.get("proto"), "cvss_score": kw.get("cvss_score"),
        "cvss_severity": kw.get("cvss_severity"), "epss": kw.get("epss"),
        "epss_percentile": kw.get("epss_percentile"), "kev": kw.get("kev", False),
        "kev_due_date": kw.get("kev_due_date"), "evidence": kw.get("evidence", {}),
        "source_tool": source_tool, "raw_ref": kw.get("raw_ref"), "dedup_key": dedup_key,
        # Set only by producers that saw a concrete observable; NULL otherwise, in which
        # case fusion falls back to dedup_key.
        "observable_key": kw.get("observable_key"),
        "exploit_refs": kw.get("exploit_refs", []),
        "exploit_available": bool(kw.get("exploit_refs")) or kw.get("kev", False),
        "cwe": kw.get("cwe"), "cvss_predicted": kw.get("cvss_predicted", False),
    }
    f["fingerprint"] = _fp(*fp_parts)
    return f


# ----------------------------------------------------------- application -----
# CVEs the distro has NOT fixed yet. A Debian host lists hundreds of these, most rated by the
# distro itself as unimportant (e.g. issues only in code that is not built); reporting every
# one buries the few that matter, which is the alert fatigue VYREX exists to cut. So the rule
# is explicit and configurable (ENRICH_UNFIXED):
#   significant (default): KEV, or CVSS >= 7.0, or EPSS >= 0.1; never one the distro itself
#                          rated unimportant / negligible / minor ("no DSA") / low, unless KEV;
#   all: every unfixed CVE (what scanners print without --ignore-unfixed);   none: no unfixed CVE.
UNFIXED_POLICY = (os.getenv("ENRICH_UNFIXED") or "significant").lower()
_DISTRO_NO_IMPACT = ("unimportant", "negligible")
# The distro's security team judged it minor ("no DSA": no advisory; fixed in a point
# release) or low priority: real, but not urgent, so not "significant" unless it is KEV.
_DISTRO_MINOR = ("no dsa", "priority low")


def report_unfixed(m, policy: str | None = None) -> bool:
    if (m.distro or {}).get("verdict") != "no_fix_yet":
        return True
    policy = policy or UNFIXED_POLICY
    if policy == "all":
        return True
    if policy == "none":
        return False
    if m.kev:
        return True
    triage = ((m.distro or {}).get("distro_triage") or "").lower()
    if any(w in triage for w in _DISTRO_NO_IMPACT + _DISTRO_MINOR):
        return False
    return (m.cvss_score or 0) >= 7.0 or (m.epss or 0) >= 0.1


def assess_application(asset_id: str, packages: list[dict], matcher: Matcher,
                       release: tuple[str, str] | None = None,
                       suppressed: list[dict] | None = None) -> list[dict]:
    """CVE findings for installed packages. Matches the distro itself says are fixed or
    never affected on this release are left out, and appended to `suppressed` (if given)
    so the run can report them; every kept finding records its distro verdict."""
    findings = []
    for pkg in packages:
        name, version = pkg.get("name"), pkg.get("version")
        if not name or not version:
            continue
        for m in matcher.match_package(name, version, pkg.get("source"), release):
            if m.suppressed:
                if suppressed is not None:
                    suppressed.append({"package": name, "version": version, "cve_id": m.cve_id,
                                       "fingerprint": _fp(asset_id, "application", m.cve_id, name, None),
                                       **m.distro})
                continue
            if not report_unfixed(m):
                continue
            predicted = not (m.cvss_severity and m.cvss_severity != "UNKNOWN")
            severity = predict_severity(m.description) if predicted else m.cvss_severity
            findings.append(_finding(
                asset_id, "application", m.cve_id,
                title=f"{m.cve_id} in {name} {version}",
                severity=severity,
                description=m.description,
                cve_id=m.cve_id, package_name=name, package_version=version,
                cvss_score=m.cvss_score, cvss_severity=m.cvss_severity,
                epss=m.epss, epss_percentile=m.epss_percentile,
                kev=m.kev, kev_due_date=m.kev_due_date,
                exploit_refs=m.exploit_refs, cwe=m.cwe, cvss_predicted=predicted,
                evidence={"matched": m.matched_range, "cvss_vector": m.cvss_vector,
                          "product": m.product, "cwe": m.cwe,
                          "cvss_predicted": predicted,
                          "exploits": [r["ref"] for r in (m.exploit_refs or [])][:5],
                          "distro": m.distro},
            ))
    return findings



# ------------------------------------------------------------- runtime (A1/A2) -----
# A process that loaded a library before it was upgraded keeps running the OLD code until it
# restarts (agent col_runtime.go sees the replaced file as "(deleted)" in /proc/<pid>/maps).
# Package scanners, and assess_application above, read the package list, so they call the CVE
# fixed. A ghost finding is a CVE that affects the version STILL RUNNING but not the version
# on disk: exactly the CVEs the upgrade fixed and the missing restart left exposed.
TIER_ORDER = ("installed", "loaded", "listening")


def runtime_index(runtime: list[dict] | None) -> dict[str, dict] | None:
    """package -> its runtime row (None: no runtime snapshot, so tiers are unknown)."""
    if runtime is None:
        return None
    return {r["package"]: r for r in runtime if r.get("package")}


def tier_for(package: str | None, idx: dict[str, dict] | None) -> str | None:
    if idx is None or not package:
        return None
    r = idx.get(package)
    if r is None:
        return "installed"
    return "listening" if r.get("listening") else "loaded"


def apply_runtime_tiers(findings: list[dict], idx: dict[str, dict] | None,
                        window: dict | None = None) -> None:
    """A2: tag every package finding installed / loaded / listening. Never hides a finding.
    `window` (db.runtime_window) records over how many snapshots the tier was observed."""
    for f in findings:
        if f.get("package_name") and f["domain"] == "application":
            if (f.get("evidence") or {}).get("runtime", {}).get("ghost"):
                continue                       # assess_runtime already set it, with the details
            tier = tier_for(f["package_name"], idx)
            f["runtime_tier"] = tier
            if tier:
                r = (idx or {}).get(f["package_name"]) or {}
                rt = {"tier": tier, "processes": r.get("processes", 0), "comms": r.get("comms", []),
                      "ports": r.get("ports", [])}
                if window:
                    rt["window"] = {"days": window["days"], "snapshots": window["snapshots"],
                                    "since": window["since"],
                                    "loaded_in": window["loaded_in"].get(f["package_name"], 0)}
                f["evidence"] = {**f.get("evidence", {}), "runtime": rt}


def assess_runtime(asset_id: str, runtime: list[dict] | None, packages: list[dict], matcher: Matcher,
                   release: tuple[str, str] | None = None) -> list[dict]:
    if not runtime:
        return []
    current = {p["name"]: p for p in packages if p.get("name")}
    findings: list[dict] = []
    for row in runtime:
        name = row.get("package")
        ghosts = row.get("ghosts") or []
        if not row.get("deleted") or not ghosts:
            continue
        pkg = current.get(name or "")
        by_version: dict[str, list[dict]] = {}
        unversioned = []
        for g in ghosts:
            if g.get("old_version") and pkg and g["old_version"] != pkg.get("version"):
                by_version.setdefault(g["old_version"], []).append(g)
            else:
                unversioned.append(g)
        for old, procs in by_version.items():
            source = pkg.get("source")
            new_hits = {m.cve_id for m in matcher.match_package(name, pkg["version"], source, release)
                        if not m.suppressed}
            for m in matcher.match_package(name, old, source, release):
                if m.suppressed or m.cve_id in new_hits or not report_unfixed(m):
                    continue
                comms = sorted({g["comm"] for g in procs})
                # listening = a process that still runs the old code has a port open (an agent
                # older than per-process ports falls back to the package's processes)
                has_ports = any("ports" in g for g in procs)
                ports = sorted({p for g in procs for p in (g.get("ports") or [])}) if has_ports \
                    else row.get("ports", [])
                tier = "listening" if ports else "loaded"
                predicted = not (m.cvss_severity and m.cvss_severity != "UNKNOWN")
                findings.append(_finding(
                    asset_id, "application", f"runtime/ghost/{m.cve_id}",
                    title=f"{m.cve_id} still running in {', '.join(comms)}: {name} {old} in memory, "
                          f"{pkg['version']} on disk",
                    severity=predict_severity(m.description) if predicted else m.cvss_severity,
                    description=m.description, cve_id=m.cve_id, package_name=name, package_version=old,
                    cvss_score=m.cvss_score, cvss_severity=m.cvss_severity, epss=m.epss,
                    epss_percentile=m.epss_percentile, kev=m.kev, kev_due_date=m.kev_due_date,
                    exploit_refs=m.exploit_refs, cwe=m.cwe, cvss_predicted=predicted,
                    dedup_key=_fp(asset_id, "runtime-ghost", m.cve_id, name),
                    evidence={"runtime": {"tier": tier,
                                          "ghost": True, "in_memory": old, "on_disk": pkg["version"],
                                          "processes": procs[:10], "ports": ports},
                              "matched": m.matched_range, "distro": m.distro,
                              "remediation": "restart the processes listed (restart_service)"},
                ))
                findings[-1]["runtime_tier"] = tier
        if unversioned:
            comms = sorted({g["comm"] for g in unversioned})
            findings.append(_finding(
                asset_id, "system", "runtime/ghost-unversioned",
                title=f"{', '.join(comms)} still run{'s' if len(comms) == 1 else ''} replaced code from "
                      f"{name or 'an unpackaged library'}",
                severity="LOW", package_name=name or None,
                description="A process maps a library file that was replaced on disk. The version it "
                            "runs is not in dpkg.log, so its CVEs cannot be named; restart it.",
                evidence={"runtime": {"ghost": True, "processes": unversioned[:10],
                                      "libs": row.get("libs", [])}},
            ))
    return findings

# ---------------------------------------------------------------- system -----
def assess_system(asset_id: str, installed: set[str], os_info: dict | None,
                  inventory_complete: bool = False) -> list[dict]:
    """Host-hardening gaps. A "not installed" claim needs a COMPLETE package list: before,
    a host that had sent no inventory at all (only flows, IDS or FIM events) was reported as
    missing auditd, a firewall and automatic updates. A package that IS present (an
    insecure service) is reported from any data."""
    findings = []
    installed = {p.lower() for p in installed}
    if not inventory_complete:
        return _insecure(asset_id, installed)

    if "auditd" not in installed:
        findings.append(_finding(
            asset_id, "system", "sys.auditd_missing",
            title="Audit daemon (auditd) not installed",
            severity="MEDIUM",
            description="No host auditing — process/file/network audit trail unavailable (CIS 4.x).",
            evidence={"check": "auditd in installed packages", "result": "missing"},
        ))

    if not (installed & FIREWALL_PKGS):
        findings.append(_finding(
            asset_id, "system", "sys.no_firewall",
            title="No host firewall package installed",
            severity="MEDIUM",
            description="None of nftables/ufw/iptables present — host-based filtering not enforced (CIS 3.x).",
            evidence={"checked": sorted(FIREWALL_PKGS), "result": "none present"},
        ))

    if "unattended-upgrades" not in installed:
        findings.append(_finding(
            asset_id, "system", "sys.no_auto_updates",
            title="Automatic security updates (unattended-upgrades) not installed",
            severity="LOW",
            description="Security patches are not applied automatically.",
            evidence={"check": "unattended-upgrades installed", "result": "missing"},
        ))

    return findings + _insecure(asset_id, installed)


def _insecure(asset_id: str, installed: set[str]) -> list[dict]:
    findings = []
    for pkg in sorted(installed & INSECURE_PKGS):
        findings.append(_finding(
            asset_id, "system", f"sys.insecure_service.{pkg}",
            title=f"Insecure/cleartext service package installed: {pkg}",
            severity="HIGH",
            description=f"{pkg} transmits credentials/data in cleartext and should be removed.",
            package_name=pkg,
            evidence={"package": pkg},
        ))
    return findings


# --------------------------------------------------------------- network -----
def assess_network(asset_id: str, flows: list[dict]) -> list[dict]:
    findings = []
    exposed: dict[int, set[str]] = defaultdict(set)
    egress: dict[int, set[str]] = defaultdict(set)

    for fl in flows:
        direction = fl.get("direction")
        if direction == "inbound":
            lp = fl.get("local_port")
            ip = fl.get("local_ip") or "0.0.0.0"
            # A database that listens on 127.0.0.1 is reachable from nowhere else.
            if lp in SENSITIVE_PORTS and not ip.startswith("127.") and ip != "::1":
                exposed[lp].add(ip)
        elif direction == "outbound":
            rp = fl.get("remote_port")
            if rp in SUSPICIOUS_EGRESS:
                egress[rp].add(fl.get("remote_ip") or "?")

    for port, ips in exposed.items():
        findings.append(_finding(
            asset_id, "network", f"net.exposed.{port}",
            title=f"Sensitive service exposed on port {port}",
            severity="MEDIUM", port=port, proto="tcp",
            description=f"A sensitive service is listening on port {port}.",
            evidence={"bind_addresses": sorted(ips)[:10]},
        ))
    for port, ips in egress.items():
        peers = sorted(p for p in ips if p and p != "?")
        # Attribute to a concrete observable ONLY when the egress is to a single peer.
        # With several peers this one row is about all of them, so pinning it to one
        # would cluster it with detections about a connection it is not solely about -
        # manufacturing corroboration rather than measuring it. Ambiguity leaves it NULL
        # and fusion falls back to dedup_key.
        obs = _observable_key(asset_id, peers[0], port) if len(peers) == 1 else None
        findings.append(_finding(
            asset_id, "network", f"net.suspicious_egress.{port}",
            title=f"Suspicious outbound traffic to port {port}",
            severity="HIGH", port=port, proto="tcp", observable_key=obs,
            description=f"Outbound connections to port {port} (commonly C2 / reverse shells).",
            evidence={"sample_remote_ips": sorted(ips)[:10], "distinct_peers": len(ips),
                      "remote_ip": peers[0] if len(peers) == 1 else None,
                      "remote_port": port},
        ))
    return findings
