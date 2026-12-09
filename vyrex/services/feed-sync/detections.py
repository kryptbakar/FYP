"""Detection content per CVE (innovation D3, "predicted-but-blind").

Which CVEs does any detection content reference, and is that content actually deployed here?

Upstream (fetched on the connected staging host, cached and carried across the gap like
every other feed):
  et-open   Emerging Threats Open Suricata rules: `reference:cve,YYYY-NNNN` and CVE ids in
            the msg. A rule shipped commented out (`# alert ...`) is recorded with
            enabled = false: Suricata loads the file but the rule never fires.
  sigmahq   SigmaHQ rules: `cve.YYYY-NNNN` tags and CVE ids in the rule's path
            (rules-emerging-threats/<year>/Exploits/CVE-.../).
  nuclei    ProjectDiscovery nuclei-templates: one template per CVE file name. A template
            PROBES for the flaw; it does not detect an attack. It is kept as kind 'scanner'
            so the blind-spot view can say "no rule, but a probe exists" (the D2 queue).

Deployed (the rule folders mounted into the sensors, read-only):
  suricata:<file>   every *.rules file Suricata loads (local.rules, mirrored ET files)
  sigma:<file>      every Sigma rule the intel-enricher runs

Archives are read in memory and never extracted (untrusted input). The honest limit, stated
on the console too: a rule with no CVE reference may still catch the attack, so the claim is
"no rule referencing this CVE", never "undetectable".
"""
from __future__ import annotations

import io
import logging
import re
import tarfile
from pathlib import Path
from typing import Any, Iterable

from fetchers import get_archive

log = logging.getLogger("feed-sync.detections")

ET_OPEN_URL = "https://rules.emergingthreats.net/open/suricata-7.0/emerging.rules.tar.gz"
SIGMA_URL = "https://codeload.github.com/SigmaHQ/sigma/tar.gz/refs/heads/master"
NUCLEI_URL = "https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/heads/main"

MAX_MEMBER = 64_000_000          # emerging-malware.rules alone is ~18 MB
CVE_RE = re.compile(r"CVE-(\d{4})-(\d{4,7})", re.I)
REF_CVE_RE = re.compile(r"reference\s*:\s*cve\s*,\s*(?:CVE-)?(\d{4})-(\d{4,7})", re.I)
SID_RE = re.compile(r"\bsid\s*:\s*(\d+)")
MSG_RE = re.compile(r'\bmsg\s*:\s*"((?:[^"\\]|\\.)*)"')
RULE_START_RE = re.compile(r"^\s*(#\s*)?(alert|drop|reject|pass)\s", re.I)
SIGMA_TAG_RE = re.compile(r"\bcve[.\-_](\d{4})[.\-](\d{4,7})\b", re.I)
SIGMA_ID_RE = re.compile(r"^id:\s*['\"]?([0-9a-fA-F-]{8,})", re.M)
SIGMA_TITLE_RE = re.compile(r"^title:\s*(.+)$", re.M)
NUCLEI_RE = re.compile(r"(?:^|/)(CVE-\d{4}-\d{4,7})\.ya?ml$", re.I)


def _cve(year: str, num: str) -> str:
    return f"CVE-{year}-{num}"


def _row(cve: str, source: str, ref: str, kind: str, deployed: bool, enabled: bool = True,
         title: str | None = None) -> dict[str, Any]:
    return {"cve_id": cve.upper(), "source": source, "ref": ref[:300], "kind": kind,
            "deployed": deployed, "enabled": enabled, "title": (title or "")[:300] or None}


# ------------------------------------------------------------- parsers ------
def parse_suricata_rules(text: str, source: str, deployed: bool) -> list[dict[str, Any]]:
    """One row per (CVE, sid). Commented-out rules are kept with enabled = False."""
    rows: dict[tuple[str, str], dict] = {}
    for line in text.splitlines():
        m = RULE_START_RE.match(line)
        if not m:
            continue
        enabled = m.group(1) is None
        sid = SID_RE.search(line)
        if not sid:
            continue
        msg = MSG_RE.search(line)
        cves = {_cve(y, n) for y, n in REF_CVE_RE.findall(line)}
        if msg:
            cves |= {_cve(y, n) for y, n in CVE_RE.findall(msg.group(1))}
        for c in cves:
            key = (c, sid.group(1))
            prev = rows.get(key)
            if prev is None or (enabled and not prev["enabled"]):
                rows[key] = _row(c, source, f"sid:{sid.group(1)}", "network", deployed, enabled,
                                 msg.group(1) if msg else None)
    return list(rows.values())


def parse_sigma_rule(text: str, path: str, source: str, deployed: bool) -> list[dict[str, Any]]:
    """CVE tags (cve.2021-44228, the SigmaHQ convention) and CVE ids in the rule's path."""
    cves = {_cve(y, n) for y, n in SIGMA_TAG_RE.findall(_tags_block(text))}
    cves |= {_cve(y, n) for y, n in CVE_RE.findall(path)}
    if not cves:
        return []
    rid = SIGMA_ID_RE.search(text)
    title = SIGMA_TITLE_RE.search(text)
    disabled = re.search(r"^status:\s*(deprecated|unsupported)\b", text, re.M) is not None
    ref = rid.group(1) if rid else path
    return [_row(c, source, ref, "host-log", deployed, not disabled,
                 title.group(1).strip().strip("'\"") if title else None) for c in sorted(cves)]


def _tags_block(text: str) -> str:
    """The YAML `tags:` list only (a CVE in the description or references is not a tag)."""
    out, inside = [], False
    for line in text.splitlines():
        if re.match(r"^tags\s*:", line):
            inside = True
            out.append(line[line.index(":") + 1:])
            continue
        if inside:
            if line.startswith((" ", "\t", "-")) or not line.strip():
                out.append(line)
            else:
                break
    return "\n".join(out)


def parse_nuclei_paths(paths: Iterable[str]) -> list[dict[str, Any]]:
    rows: dict[str, dict] = {}
    for p in paths:
        m = NUCLEI_RE.search(p)
        if not m:
            continue
        rel = p.split("/", 1)[1] if "/" in p else p          # drop the archive's top folder
        protocol = rel.split("/", 1)[0]
        rows.setdefault(f"{m.group(1).upper()}|{rel}",
                        _row(m.group(1), "nuclei", rel, "scanner", False, True, protocol))
    return list(rows.values())


# ------------------------------------------------------------- archives -----
def _members(blob: bytes):
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        for m in tar:
            if m.isfile() and m.size <= MAX_MEMBER:
                yield m, tar


def parse_et_archive(blob: bytes) -> list[dict[str, Any]]:
    rows = []
    for m, tar in _members(blob):
        if m.name.endswith(".rules"):
            rows += parse_suricata_rules(tar.extractfile(m).read().decode("utf-8", "replace"),
                                         "et-open", deployed=False)
    return rows


def parse_sigma_archive(blob: bytes) -> list[dict[str, Any]]:
    rows = []
    for m, tar in _members(blob):
        rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
        # rules/, rules-emerging-threats/, rules-threat-hunting/ ...; deprecated/ is skipped.
        if rel.startswith("rules") and rel.endswith((".yml", ".yaml")):
            rows += parse_sigma_rule(tar.extractfile(m).read().decode("utf-8", "replace"),
                                     rel, "sigmahq", deployed=False)
    return rows


def parse_nuclei_archive(blob: bytes) -> list[dict[str, Any]]:
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        return parse_nuclei_paths(m.name for m in tar if m.isfile())


UPSTREAM = (("et-open", ET_OPEN_URL, parse_et_archive),
            ("sigmahq", SIGMA_URL, parse_sigma_archive),
            ("nuclei", NUCLEI_URL, parse_nuclei_archive))


def fetch_upstream(client) -> dict[str, list[dict[str, Any]]]:
    """{source: rows}. A source that fails or parses to nothing is left out, so the previous
    snapshot of that source is kept (an empty snapshot never replaces a table)."""
    out: dict[str, list[dict[str, Any]]] = {}
    for source, url, parse in UPSTREAM:
        try:
            rows = parse(get_archive(client, url))
        except Exception as e:  # noqa: BLE001 - one source failing must not stop the others
            log.warning("detections: %s skipped (%s)", source, e)
            continue
        if rows:
            out[source] = rows
            log.info("detections: %s -> %d CVE references (%d CVEs)", source, len(rows),
                     len({r["cve_id"] for r in rows}))
        else:
            log.warning("detections: %s parsed to nothing; keeping the previous snapshot", source)
    return out


# ------------------------------------------------------------- deployed -----
def scan_deployed(root: Path) -> list[dict[str, Any]]:
    """Every rule file under `root` (the sensors' rule folders, mounted read-only)."""
    rows: list[dict[str, Any]] = []
    if not root.is_dir():
        return rows
    for f in sorted(root.rglob("*")):
        if not f.is_file() or f.stat().st_size > 50_000_000:
            continue
        text = f.read_text("utf-8", "replace")
        if f.suffix == ".rules":
            rows += parse_suricata_rules(text, f"suricata:{f.name}", deployed=True)
        elif f.suffix in (".yml", ".yaml"):
            rows += parse_sigma_rule(text, f.relative_to(root).as_posix(), f"sigma:{f.name}", deployed=True)
    return rows
