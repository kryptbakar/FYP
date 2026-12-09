"""Distro security trackers: has a Debian/Ubuntu release already fixed this CVE?

Why this feed exists. NVD describes vulnerable versions in UPSTREAM terms (glibc
[2.34, 2.39)). Debian and Ubuntu fix stable releases by backporting the patch and
bumping only the package revision: glibc 2.36-9 becomes 2.36-9+deb12u3 and stays
"2.36" upstream forever. Matching on NVD alone therefore reports every patched stable
host as vulnerable. That was reproduced live (CVE-2023-4911 on libc6 2.36-9+deb12u14,
which Debian fixed at +deb12u3; CVE-2023-0286 on openssl 3.0.2-0ubuntu1.15, which
Ubuntu fixed at 0ubuntu1.8). The distros publish exactly what is needed to correct it.

Sources (both authoritative, both current; checked 2026-11-29):
* Debian: the Security Tracker's full JSON (one ~90 MB file, every release). It says
  per source package, CVE and release: resolved at version X, resolved at "0" (= never
  affected), or open/undetermined.
* Ubuntu: Canonical's per-release CVE OVAL (~14 MB bz2 per release). Each criterion
  names the source package and says "has been fixed (note: 'X')" or "may need
  fixing"; the OVAL objects also list that source's binary package names, which the
  Debian JSON does not.
  (OSV's per-release exports, Debian:12 and Ubuntu:22.04:LTS, were rejected: both
  stopped updating in October 2024. The current full Ubuntu OSV export is 847 MB.)

Output rows are the mirror's shape:
  fixes:    {distro, release, package (source), cve_id, status, fixed_version, note}
            status: fixed | not_affected | open
  binaries: {distro, release, binary_name, source}
Releases are keyed by codename (bookworm, jammy, ...), the one name both distros use.
"""
from __future__ import annotations

import bz2
import logging
import re
import tempfile
# defusedxml: the OVAL is downloaded from the internet by the one internet-facing job, so
# DTDs, entity expansion and external entities are refused outright (security scan B314).
import defusedxml.ElementTree as ET
from typing import IO, Any, Iterable

log = logging.getLogger("feed-sync.distro")

DEBIAN_TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
UBUNTU_OVAL_URL = "https://security-metadata.canonical.com/oval/com.ubuntu.{codename}.cve.oval.xml.bz2"

# Releases the trackers still cover (bullseye left the Debian tracker when its LTS ended,
# Aug 2026). Override with DISTRO_RELEASES; a release that yields no rows is not covered.
DEFAULT_RELEASES = "debian:bookworm,debian:trixie,ubuntu:focal,ubuntu:jammy,ubuntu:noble"

STATUSES = ("fixed", "not_affected", "open")


def parse_releases(spec: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for item in (spec or "").split(","):
        item = item.strip().lower()
        if not item:
            continue
        distro, _, codename = item.partition(":")
        if distro not in ("debian", "ubuntu") or not re.fullmatch(r"[a-z]+", codename or ""):
            raise ValueError(f"bad DISTRO_RELEASES entry {item!r} (want debian:<codename> or ubuntu:<codename>)")
        out.setdefault(distro, set()).add(codename)
    return out


# ------------------------------------------------------------------ Debian ----
def _debian_triage(status: str, r: dict) -> str:
    """Debian's own rating of an unfixed issue, kept with the verdict: "unimportant" (no
    security impact on Debian's build, in Debian's judgement), "no DSA: Minor issue"
    (real, left for a point release), or not yet triaged."""
    parts = []
    if r.get("urgency") and r["urgency"] != "not yet assigned":
        parts.append(f"urgency {r['urgency']}")
    if r.get("nodsa"):
        parts.append(f"no DSA: {r['nodsa']}")
    return "; ".join(parts) or ("not yet triaged" if status == "open" else status)


def parse_debian_tracker(data: dict[str, Any], releases: Iterable[str]) -> list[dict[str, Any]]:
    wanted = set(releases)
    rows: list[dict[str, Any]] = []
    for package, cves in data.items():
        if not isinstance(cves, dict):
            continue
        for cve_id, info in cves.items():
            if not cve_id.startswith("CVE-") or not isinstance(info, dict):
                continue          # TEMP-xxxx placeholders have no CVE to match against
            for rel, r in (info.get("releases") or {}).items():
                if rel not in wanted or not isinstance(r, dict):
                    continue
                status, fixed = r.get("status"), r.get("fixed_version")
                if status == "resolved" and fixed == "0":
                    row = ("not_affected", None, "the tracker marks this release never affected")
                elif status == "resolved" and fixed:
                    row = ("fixed", fixed, None)
                elif status in ("open", "undetermined"):
                    row = ("open", None, _debian_triage(status, r))
                else:
                    continue
                rows.append({"distro": "debian", "release": rel, "package": package,
                             "cve_id": cve_id, "status": row[0], "fixed_version": row[1],
                             "note": row[2]})
    return rows


# ------------------------------------------------------------------ Ubuntu ----
_CRIT = re.compile(r"^(?P<src>\S+) source package in [a-z]+,? (?P<what>.*)$")
_NOTE = re.compile(r"\(note: '([^']*)'\)")
_PRIO = re.compile(r" - ([A-Za-z]+)\s*$")          # "CVE-... on Ubuntu 22.04 LTS (jammy) - negligible"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_ubuntu_oval(stream: IO[bytes], codename: str) -> tuple[list[dict], list[dict]]:
    """Stream-parse one release's CVE OVAL (the file is ~360 MB uncompressed)."""
    defs: list[tuple[list[str], list[tuple[str, str]], str | None]] = []  # (cves, criteria, priority)
    tests: dict[str, tuple[str, str]] = {}                       # dpkginfo_test -> (obj, state)
    objects: dict[str, str] = {}                                 # object -> variable
    variables: dict[str, list[str]] = {}                         # variable -> binary names
    states: dict[str, str] = {}                                  # state -> "less than" evr

    for _, el in ET.iterparse(stream, events=("end",)):
        tag = _local(el.tag)
        if tag == "definition":
            if el.get("class") == "vulnerability":
                cves = [r.get("ref_id") for r in el.iter() if _local(r.tag) == "reference"
                        and r.get("source") == "CVE" and (r.get("ref_id") or "").startswith("CVE-")]
                crit = [(c.get("test_ref"), c.get("comment") or "") for c in el.iter()
                        if _local(c.tag) == "criterion"]
                title = next((t.text or "" for t in el.iter() if _local(t.tag) == "title"), "")
                prio = _PRIO.search(title)
                if cves:
                    defs.append((cves, crit, prio.group(1).lower() if prio else None))
            el.clear()
        elif tag == "dpkginfo_test":
            obj = st = None
            for c in el:
                if _local(c.tag) == "object":
                    obj = c.get("object_ref")
                elif _local(c.tag) == "state":
                    st = c.get("state_ref")
            tests[el.get("id")] = (obj, st)
            el.clear()
        elif tag == "dpkginfo_object":
            for c in el:
                if _local(c.tag) == "name" and c.get("var_ref"):
                    objects[el.get("id")] = c.get("var_ref")
            el.clear()
        elif tag == "constant_variable":
            variables[el.get("id")] = [v.text.strip() for v in el if _local(v.tag) == "value" and v.text]
            el.clear()
        elif tag == "dpkginfo_state":
            for c in el:
                if _local(c.tag) == "evr" and c.get("operation") == "less than" and c.text:
                    states[el.get("id")] = c.text.strip()
            el.clear()

    fixes: dict[tuple[str, str], dict] = {}
    binaries: dict[str, str] = {}
    for cves, crit, prio in defs:
        for test_ref, comment in crit:
            m = _CRIT.match(comment)
            t = tests.get(test_ref)
            if not m or not t:
                continue          # the release check, or a kernel variable_test (not handled)
            src, what = m.group("src"), m.group("what")
            for b in variables.get(objects.get(t[0], ""), []):
                binaries.setdefault(b, src)
            if "has been fixed" in what:
                note = _NOTE.search(what)
                fixed = states.get(t[1]) or (note.group(1) if note else None)
                if not fixed:
                    continue
                status, note_txt = "fixed", None
            elif "may need fixing" in what or "is affected" in what:
                status, fixed = "open", None
                note_txt = f"ubuntu priority {prio}" if prio else "not yet triaged"
            else:
                continue
            for cve in cves:
                fixes[(src, cve)] = {"distro": "ubuntu", "release": codename, "package": src,
                                     "cve_id": cve, "status": status, "fixed_version": fixed,
                                     "note": note_txt}
    bins = [{"distro": "ubuntu", "release": codename, "binary_name": b, "source": s}
            for b, s in sorted(binaries.items())]
    return list(fixes.values()), bins


# ------------------------------------------------------------------ online ----
def fetch(client, releases: dict[str, set[str]]) -> tuple[list[dict], list[dict]]:
    """THE internet-facing part (called by sync.py in online mode only)."""
    fixes: list[dict] = []
    bins: list[dict] = []
    if releases.get("debian"):
        r = client.get(DEBIAN_TRACKER_URL, timeout=300)
        r.raise_for_status()
        got = parse_debian_tracker(r.json(), releases["debian"])
        log.info("debian tracker: %d rows for %s", len(got), sorted(releases["debian"]))
        fixes += got
    for codename in sorted(releases.get("ubuntu", ())):
        with tempfile.TemporaryFile() as tmp:
            with client.stream("GET", UBUNTU_OVAL_URL.format(codename=codename), timeout=300) as r:
                r.raise_for_status()
                for chunk in r.iter_bytes():
                    tmp.write(chunk)
            tmp.seek(0)
            f, b = parse_ubuntu_oval(bz2.open(tmp), codename)
        log.info("ubuntu %s OVAL: %d rows, %d binaries", codename, len(f), len(b))
        fixes += f
        bins += b
    return fixes, bins


def coverage(fixes: list[dict]) -> list[tuple[str, str]]:
    return sorted({(r["distro"], r["release"]) for r in fixes})
