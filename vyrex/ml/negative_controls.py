"""Negative controls for fusion: finding sets that must NOT become one corroborated incident.

The fusion engine (fusion.py) merges findings that share an exact key and counts the distinct
tools in the merged cluster as corroboration. Its positive behaviour is scored by
eval_fusion.py against a labelled sample. This harness asks the opposite question, as the
Group-29 survey ("The Plausibility-Validity Gap", section X-E) asks of every correlator: how
often does it produce an incident, or a "two tools agree" signal, where there is none?

Three families, each built with the same key recipes the producers use (pinned by
tests/test_negative_controls.py against services/enrichment/domains.py):

  coincidental   same host, same minute, unrelated activity (different peer, different CVE)
  near-miss      one element differs from a real incident (port, host, peer)
  adversarial    built to look corroborated: the second "tool" saw only what the attacker
                 wrote, or two tools parsed the same single log record

Spurious incident = distinct issues land in one cluster. Spurious corroboration = a cluster
reports n_tools >= 2 although the issues are distinct or the truth has fewer than two
independent sources.
Coincidental and near-miss controls test the key design (exact keys, so they should never
merge). Adversarial controls test the consensus signal itself, and exact keys cannot pass
them: a key says WHAT was observed, not WHO independently observed it. That is measured
here rather than assumed, and it is what reliability-weighted consensus has to fix.

Usage:  python negative_controls.py [--out reports/]
"""
from __future__ import annotations

import argparse
import hashlib
from datetime import datetime, timezone
from pathlib import Path

from fusion import build_clusters


def fp(*parts) -> str:
    """services/enrichment/domains.py::_fp and services/intel-enricher/db.py::fp."""
    return hashlib.sha1("|".join(str(p) for p in parts).encode(), usedforsecurity=False).hexdigest()


def observable_key(asset: str, remote_ip: str | None, remote_port) -> str | None:
    """services/enrichment/domains.py::_observable_key (byte-identical, pinned by a test)."""
    if not remote_ip:
        return None
    return fp(asset, "flow", remote_ip, remote_port if remote_port is not None else "")


def _flow(i: int, tool: str, asset: str, ip: str, port: int, rule: str, sensor: str) -> dict:
    """A network detection as a producer would file it. `sensor` is the raw source the tool
    read (truth only, never seen by fusion): two tools reading one record are one source."""
    return {"id": i, "source_tool": tool, "asset": asset, "severity": "high",
            "observable_key": observable_key(asset, ip, port),
            "dedup_key": fp(asset, tool, rule), "sensor": sensor}


def _vuln(i: int, tool: str, asset: str, cve: str) -> dict:
    # Vulnerability findings cluster on dedup_key: the same CVE on the same asset is one issue.
    return {"id": i, "source_tool": tool, "asset": asset, "severity": "high",
            "observable_key": None, "dedup_key": f"cve:{cve}:{asset}", "sensor": f"{tool}:{asset}"}


def controls() -> list[dict]:
    """Each control: findings + how many independent sources the truth has + whether the
    findings are truly one issue. Coincidental and near-miss controls are NOT one issue;
    adversarial ones are one real issue that only LOOKS independently corroborated."""
    C = []

    def add(family, name, findings, why, one_issue=False):
        C.append({"family": family, "name": name, "findings": findings, "why": why,
                  "one_issue": one_issue,
                  "independent_sources": len({f["sensor"] for f in findings})})

    # Coincidental: same host, same minute, unrelated.
    add("coincidental", "two peers, same host and minute",
        [_flow(1, "agent", "web-01", "203.0.113.45", 4444, "net.suspicious_egress", "agent:web-01"),
         _flow(2, "sigma", "web-01", "198.51.100.7", 443, "proxy_c2_beacon", "syslog:web-01")],
        "an agent egress alert and a Sigma hit on the same host, different destinations")
    add("coincidental", "two CVEs, same host",
        [_vuln(3, "trivy", "web-01", "CVE-2024-3094"), _vuln(4, "nuclei", "web-01", "CVE-2023-44487")],
        "two scanners, two different vulnerabilities on one host")
    add("coincidental", "IOC hit and unrelated rule, same port",
        [_flow(5, "misp", "web-01", "203.0.113.45", 4444, "ioc", "misp:web-01"),
         _flow(6, "agent", "web-01", "192.0.2.10", 4444, "net.suspicious_egress", "agent:web-01")],
        "a MISP indicator match and an agent alert sharing only the port number")
    # Near-miss: one element differs from a real incident.
    add("near-miss", "same peer, adjacent port",
        [_flow(7, "agent", "web-01", "203.0.113.45", 4444, "net.suspicious_egress", "agent:web-01"),
         _flow(8, "sigma", "web-01", "203.0.113.45", 4445, "proxy_c2_beacon", "syslog:web-01")],
        "same destination IP, port 4444 vs 4445")
    add("near-miss", "same peer and port, different host",
        [_flow(9, "agent", "web-01", "203.0.113.45", 4444, "net.suspicious_egress", "agent:web-01"),
         _flow(10, "sigma", "web-02", "203.0.113.45", 4444, "proxy_c2_beacon", "syslog:web-02")],
        "the same C2 endpoint contacted from two hosts: two incidents, possibly one campaign")
    add("near-miss", "same CVE, different host",
        [_vuln(11, "trivy", "web-01", "CVE-2024-3094"), _vuln(12, "trivy", "web-02", "CVE-2024-3094")],
        "one CVE on two hosts")
    add("near-miss", "same rule, same host, different peer",
        [_flow(13, "agent", "web-01", "203.0.113.45", 4444, "net.suspicious_egress", "agent:web-01"),
         _flow(14, "agent", "web-01", "203.0.113.46", 4444, "net.suspicious_egress", "agent:web-01")],
        "one rule firing twice for two destinations: the rule identity must not merge them")
    # Adversarial: built to look corroborated.
    add("adversarial", "attacker-written log line",
        [_flow(15, "agent", "web-01", "203.0.113.45", 4444, "net.suspicious_egress", "agent:web-01"),
         dict(_flow(16, "sigma", "web-01", "203.0.113.45", 4444, "proxy_c2_beacon", "agent:web-01"),
              note="the attacker on web-01 wrote the syslog line the Sigma rule matched")],
        "the second tool's only input is text the attacker controls on the same host", one_issue=True)
    add("adversarial", "two parsers, one record",
        [_flow(17, "sigma", "web-01", "203.0.113.45", 4444, "proxy_c2_beacon", "syslog:web-01"),
         _flow(18, "wazuh", "web-01", "203.0.113.45", 4444, "100200", "syslog:web-01")],
        "Sigma and Wazuh both parsed the same single syslog record", one_issue=True)
    return C


def score(cs: list[dict]) -> list[dict]:
    out = []
    for c in cs:
        clusters = build_clusters([{k: v for k, v in f.items() if k not in ("sensor", "note", "asset")}
                                   for f in c["findings"]])
        keys = {tuple(r["members"]) for r in clusters.values()}
        # The corroboration fusion CLAIMS: independent sources since reliability.py; it was
        # the distinct-tool count before (2026-12-18), when both adversarial controls failed.
        n_tools = max(r.get("n_sources", r["n_tools"]) for r in clusters.values())
        merged = len(keys) == 1 and len(c["findings"]) > 1
        out.append({**c, "merged": merged, "n_tools": n_tools,
                    "spurious_incident": merged and not c["one_issue"],
                    # "Two tools agree" is false when the issues are distinct, or when the
                    # two tools had fewer than two independent sources between them.
                    "spurious_corroboration": n_tools >= 2 and (not c["one_issue"]
                                                                or c["independent_sources"] < 2)})
    return out


def rates(rows: list[dict]) -> dict[str, dict]:
    fams = {}
    for r in rows:
        f = fams.setdefault(r["family"], {"n": 0, "incident": 0, "corroboration": 0})
        f["n"] += 1
        f["incident"] += r["spurious_incident"]
        f["corroboration"] += r["spurious_corroboration"]
    return fams


def to_markdown(rows: list[dict]) -> str:
    L = ["# Fusion negative controls", "",
         f"_Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC} by ml/negative_controls.py._", "",
         "| family | controls | spurious incident (distinct issues merged) | spurious corroboration (≥ 2 sources claimed without 2 independent ones) |",
         "|---|---|---|---|"]
    for fam, r in rates(rows).items():
        L.append(f"| {fam} | {r['n']} | {r['incident']}/{r['n']} | {r['corroboration']}/{r['n']} |")
    L += ["", "| control | family | merged | sources claimed | independent sources (truth) | why |", "|---|---|---|---|---|---|"]
    for r in rows:
        L.append(f"| {r['name']} | {r['family']} | {'yes' if r['merged'] else 'no'} | {r['n_tools']} | "
                 f"{r['independent_sources']} | {r['why']} |")
    return "\n".join(L) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=None, help="directory for negative-controls-<stamp>.md")
    a = ap.parse_args()
    md = to_markdown(score(controls()))
    print(md)
    if a.out:
        p = Path(a.out) / f"negative-controls-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.md"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(md, encoding="utf-8")
        print(f"wrote {p}")


if __name__ == "__main__":
    main()
