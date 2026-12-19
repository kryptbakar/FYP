"""Package -> CVE matching, enriched from the local mirror only (air-gapped).

Loads the whole mirror into memory (small for a bounded/seed mirror) and answers
"which CVEs affect this (package, version)?", attaching CVSS + EPSS + KEV. This is
the adaptation of the reference Cve-Extractor / cve-watch enrichment idea: every
match carries the *why* (matched product, version range, scores) so findings are
explainable.

Distro backports (review fix, matcher false positives). NVD ranges are UPSTREAM versions,
but Debian and Ubuntu fix stable releases by backporting the patch and bumping only the
package revision, so on NVD alone every patched stable host stays "vulnerable" forever
(reproduced: CVE-2023-4911 on libc6 2.36-9+deb12u14, fixed by Debian at +deb12u3). So each
NVD match is now checked against the distro's own verdict (feed-sync's `distro` feed):

* the distro says FIXED and the installed version is at or past the fix (exact dpkg
  ordering): the match is suppressed;
* the distro says the release was NEVER AFFECTED: suppressed;
* the distro files the CVE under a DIFFERENT source package: suppressed (NVD's product name
  matched other software, e.g. uutils' Rust coreutils against GNU coreutils);
* anything else is KEPT and says why: still vulnerable (with the fix to install), no fix
  released yet, no distro verdict for this CVE, release not mirrored, or release unknown.

It fails towards reporting: only a positive distro verdict removes a match, never missing
data.
"""
from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import psycopg

import version as ver

log = logging.getLogger("enrichment.matcher")


@dataclass
class Match:
    cve_id: str
    product: str
    matched_range: str
    cvss_score: float | None
    cvss_severity: str | None
    cvss_vector: str | None
    description: str | None
    epss: float | None
    epss_percentile: float | None
    kev: bool
    kev_due_date: Any | None
    extra: dict = field(default_factory=dict)
    exploit_refs: list = field(default_factory=list)
    cwe: str | None = None
    distro: dict = field(default_factory=dict)   # the backport verdict (see module docstring)

    @property
    def suppressed(self) -> bool:
        return self.distro.get("verdict") in SUPPRESSING


# verdicts that remove an NVD match: the distro itself says this host is not vulnerable
SUPPRESSING = {"fixed_in_distro", "not_affected", "other_package", "distro_silent"}

# How long a distro may take to triage a new CVE before its silence counts as "does not apply"
# (an NVD-only match on a covered release). Recent CVEs are kept while the tracker catches up.
DISTRO_LAG_DAYS = int(os.getenv("DISTRO_LAG_DAYS") or "30")

UBUNTU_CODENAMES = {"18.04": "bionic", "20.04": "focal", "22.04": "jammy", "24.04": "noble",
                    "24.10": "oracular", "25.04": "plucky", "25.10": "questing"}
DEBIAN_CODENAMES = {"10": "buster", "11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky"}


def detect_release(os_info: dict | None) -> tuple[str, str] | None:
    """(distro, codename) from the agent's osquery os_version row, or None.

    Deliberately NOT guessed from package versions: comparing a host against the wrong
    release's verdicts could hide a real vulnerability."""
    o = os_info or {}
    ident = f"{o.get('platform') or ''} {o.get('name') or ''}".lower()
    distro = "ubuntu" if "ubuntu" in ident else ("debian" if "debian" in ident else None)
    if not distro:
        return None
    code = str(o.get("codename") or "").strip().lower()
    if not code:                      # "12 (bookworm)" / "22.04.4 LTS (Jammy Jellyfish)"
        m = re.search(r"\(([A-Za-z]+)", str(o.get("version") or ""))
        code = m.group(1).lower() if m else ""
    if not code:
        num = re.match(r"\d+(?:\.\d+)?", str(o.get("version") or ""))
        table = UBUNTU_CODENAMES if distro == "ubuntu" else DEBIAN_CODENAMES
        key = num.group(0) if num else ""
        code = table.get(key if distro == "ubuntu" else key.split(".")[0], "")
    return (distro, code) if re.fullmatch(r"[a-z]+", code) else None


def parse_source(source: str | None) -> tuple[str | None, str | None]:
    """osquery deb_packages.source: "glibc", or "bash (5.2.15-2)" when the binary's own
    version differs from its source's (binNMUs etc.). Fix versions are SOURCE versions."""
    s = (source or "").strip()
    if not s:
        return None, None
    m = re.fullmatch(r"(\S+)\s*\(([^)]+)\)", s)
    return (m.group(1), m.group(2).strip()) if m else (s.split()[0], None)


class Matcher:
    """CVE matching against the local mirror, loaded ON DEMAND.

    The full NVD mirror is 430k+ CVEs and millions of affected ranges, and the distro feed
    200k verdicts; loading either whole on every assessment cycle does not fit a small
    host. So only the small tables (EPSS, KEV, exploits, aliases, distro coverage) load up
    front; NVD ranges load per PRODUCT, distro verdicts per SOURCE PACKAGE, and CVE details
    in batches, each the first time a package needs them, and are cached for the run.

    Two ways a package gets a CVE:
    * NVD ranges (upstream versions), then judged against the distro's verdict (module
      docstring): the only path for software the distros do not track;
    * DISTRO-FIRST: every CVE the host's distro lists for the installed SOURCE package on
      this release, judged by exact dpkg ordering. This is how distro-aware scanners work,
      and it does not depend on guessing NVD's product name for a Debian package (the
      17-entry alias table was the only bridge before).
    """

    def __init__(self, conn: psycopg.Connection | None = None) -> None:
        self.conn = conn
        self.by_product: dict[str, list[dict]] = {}      # product -> NVD rows (cache)
        self.epss: dict[str, dict] = {}
        self.kev: dict[str, dict] = {}
        self.exploit: dict[str, list] = {}
        self.alias: dict[str, str] = {}
        self.distro_fix: dict[tuple[str, str, str, str], dict] = {}   # (distro, rel, src, cve); tests prefill
        self.distro_bin: dict[tuple[str, str, str], str] = {}         # (distro, rel, binary) -> src
        self.distro_coverage: set[tuple[str, str]] = set()
        self.cve_meta: dict[str, dict | None] = {}                    # cve -> NVD details (cache)
        self._products_loaded: set[str] = set()
        self._by_src: dict[tuple[str, str, str], dict] = {}
        self._bins_loaded: set[tuple[str, str, str]] = set()
        self._cve_pkgs: dict[tuple[str, str, str], set[str]] = {}    # (d, rel, cve) -> source packages
        self.distro_tables = True
        # False = the mirror was never filled (a fresh install before the first feed-sync):
        # "no CVE matched" then says nothing about the host. See load() and main.run_once().
        self.has_mirror = True

    @classmethod
    def load(cls, conn: psycopg.Connection) -> "Matcher":
        m = cls(conn)
        with conn.cursor() as cur:
            cur.execute("SELECT count(to_regclass(t)) FROM unnest(%s::text[]) t",
                        (["epss", "kev", "pkg_product_alias", "nvd_cve", "nvd_affected"],))
            if cur.fetchone()[0] < 5:
                m.has_mirror = m.distro_tables = False
                log.warning("no vulnerability mirror yet (run feed-sync): hosts and compliance are "
                            "assessed, packages are NOT matched against CVEs")
                return m
            cur.execute("SELECT count(*) FROM epss")       # EPSS is fetched with each CVE (all CVEs: ~300k)
            n_epss = cur.fetchone()[0]
            cur.execute("SELECT cve_id, due_date FROM kev")
            for cve_id, due in cur.fetchall():
                m.kev[cve_id] = {"due_date": due}
            # exploit availability (Exploit-DB / Metasploit / PoC). Table may not exist on a
            # cold stack (feed-sync not run yet) — degrade to "no exploit data" rather than fail.
            try:
                cur.execute("SELECT cve_id, source, ref, type, title FROM exploit_refs")
                for cve_id, source, ref, typ, title in cur.fetchall():
                    m.exploit.setdefault(cve_id, []).append(
                        {"source": source, "ref": ref, "type": typ, "title": title})
            except psycopg.errors.UndefinedTable:
                conn.rollback()
            cur.execute("SELECT deb_name, product FROM pkg_product_alias")
            for deb, product in cur.fetchall():
                m.alias[deb.lower()] = product.lower()
            try:
                cur.execute("SELECT distro, release FROM distro_coverage WHERE rows > 0")
                m.distro_coverage = {(d, r) for d, r in cur.fetchall()}
            except psycopg.errors.UndefinedTable:
                conn.rollback()
                m.distro_tables = False
                log.warning("no distro feed in the mirror (run feed-sync --feeds distro): "
                            "backported fixes cannot be recognised, so patched packages may be reported")
            cur.execute("SELECT count(*) FROM nvd_cve")
            n_cve = cur.fetchone()[0]
        m.has_mirror = bool(n_cve or m.distro_coverage)
        if not m.has_mirror:
            log.warning("the vulnerability mirror is empty (run feed-sync): packages are NOT matched against CVEs")
        log.info("mirror: nvd_cves=%d (ranges loaded per product) epss=%d kev=%d exploit=%d aliases=%d "
                 "distro_releases=%s", n_cve, n_epss, len(m.kev), len(m.exploit), len(m.alias),
                 ",".join(f"{d}:{r}" for d, r in sorted(m.distro_coverage)) or "none")
        return m

    # --------------------------------------------------------- on-demand loads ---
    def _product_rows(self, product: str) -> list[dict]:
        if self.conn is not None and product not in self._products_loaded:
            self._products_loaded.add(product)
            with self.conn.cursor() as cur:
                cur.execute(
                    """SELECT a.cve_id, a.version_start, a.version_start_incl, a.version_end, a.version_end_excl,
                              c.cvss_score, c.cvss_severity, c.cvss_vector, c.cwe, c.description, c.published,
                              e.epss, e.percentile
                       FROM nvd_affected a JOIN nvd_cve c USING (cve_id) LEFT JOIN epss e USING (cve_id)
                       WHERE a.product = %s""", (product,))
                rows = cur.fetchall()
                self.by_product[product] = [
                    {"cve_id": cve, "vs": vs, "vsi": vsi, "ve": ve, "vee": vee,
                     "score": score, "sev": sev, "vec": vec, "cwe": cwe, "desc": desc, "published": pub}
                    for (cve, vs, vsi, ve, vee, score, sev, vec, cwe, desc, pub, _e, _p) in rows]
                for (cve, *_, e, p) in rows:
                    self._remember_epss(cve, e, p)
        return self.by_product.get(product, [])

    def _distro_src(self, d: str, rel: str, src: str) -> dict[str, dict]:
        """{cve: verdict} the distro publishes for this source package on this release."""
        key = (d, rel, src)
        if self.conn is None:            # unit tests fill distro_fix directly
            return {k[3]: v for k, v in self.distro_fix.items() if k[:3] == key}
        if key not in self._by_src:
            rows: dict[str, dict] = {}
            if self.distro_tables:
                with self.conn.cursor() as cur:
                    cur.execute("""SELECT cve_id, status, fixed_version, note FROM distro_fixes
                                   WHERE distro=%s AND release=%s AND package=%s""", key)
                    rows = {cve: {"status": st, "fixed_version": fx, "note": note}
                            for cve, st, fx, note in cur.fetchall()}
            self._by_src[key] = rows
        return self._by_src[key]

    def _bin_source(self, d: str, rel: str, binary: str) -> str | None:
        key = (d, rel, binary)
        if self.conn is not None and self.distro_tables and key not in self._bins_loaded:
            self._bins_loaded.add(key)
            with self.conn.cursor() as cur:
                cur.execute("SELECT source FROM distro_binaries WHERE distro=%s AND release=%s AND binary_name=%s", key)
                row = cur.fetchone()
                if row:
                    self.distro_bin[key] = row[0]
        return self.distro_bin.get(key)

    def _packages_listing(self, d: str, rel: str, cve: str) -> set[str]:
        """Which source packages the distro files this CVE under on this release."""
        key = (d, rel, cve)
        if self.conn is None:
            return {k[2] for k in self.distro_fix if k[0] == d and k[1] == rel and k[3] == cve}
        if key not in self._cve_pkgs:
            pk: set[str] = set()
            if self.distro_tables:
                with self.conn.cursor() as cur:
                    cur.execute("SELECT package FROM distro_fixes WHERE distro=%s AND release=%s AND cve_id=%s", key)
                    pk = {r[0] for r in cur.fetchall()}
            self._cve_pkgs[key] = pk
        return self._cve_pkgs[key]

    def _meta(self, cves: list[str]) -> None:
        """NVD details for CVEs found distro-first (batched; NULL when NVD has none)."""
        need = [c for c in cves if c not in self.cve_meta]
        if not need or self.conn is None:
            return
        with self.conn.cursor() as cur:
            cur.execute("""SELECT c.cve_id, c.cvss_score, c.cvss_severity, c.cvss_vector, c.cwe, c.description,
                                  e.epss, e.percentile
                           FROM nvd_cve c LEFT JOIN epss e USING (cve_id) WHERE c.cve_id = ANY(%s)""", (need,))
            for cve, score, sev, vec, cwe, desc, e, p in cur.fetchall():
                self.cve_meta[cve] = {"score": score, "sev": sev, "vec": vec, "cwe": cwe, "desc": desc}
                self._remember_epss(cve, e, p)
            # a CVE with an EPSS score but no NVD record yet (distro-first finds these)
            cur.execute("SELECT cve_id, epss, percentile FROM epss WHERE cve_id = ANY(%s)",
                        ([c for c in need if c not in self.epss],))
            for cve, e, p in cur.fetchall():
                self._remember_epss(cve, e, p)
        for c in need:
            self.cve_meta.setdefault(c, None)

    def prefetch(self, cves: list[str]) -> None:
        """Load NVD details and EPSS for these CVEs in one batch (scanner imports call this:
        EPSS is no longer loaded whole, so a scanner CVE must be fetched like any other)."""
        self._meta([c for c in cves if c])

    def _remember_epss(self, cve: str, e, p) -> None:
        if e is not None and cve not in self.epss:
            self.epss[cve] = {"epss": float(e), "percentile": float(p) if p is not None else None}

    # ----------------------------------------------------------------- match ---
    def products_for(self, deb_name: str) -> set[str]:
        name = deb_name.lower()
        out = {name}
        if name in self.alias:
            out.add(self.alias[name])
        return out

    def _source_of(self, deb_name: str, version: str, source: str | None,
                   release: tuple[str, str]) -> tuple[str, str]:
        """(source package, the installed version the distro's fix version is comparable to).

        The two distros publish fix versions of DIFFERENT things. Debian's tracker gives the
        SOURCE version; Canonical's OVAL compares the BINARY package version ("The binary
        package version is less than ..."). They differ whenever a binary carries its own
        epoch: Ubuntu's bsdutils is 1:2.37.2-4ubuntu3.6 while its source util-linux is
        2.37.2-4ubuntu3.6, and the fix is 1:2.37.2-4ubuntu2. Comparing the source version
        there reported 56 already-fixed CVEs on a fully patched Ubuntu 22.04 (found by the
        Trivy/Grype benchmark, eval/bench_matcher.py)."""
        src, src_ver = parse_source(source)
        src = src or self._bin_source(release[0], release[1], deb_name.lower()) or deb_name.lower()
        installed = version if release[0] == "ubuntu" else (src_ver or version)
        return src, installed

    def match_package(self, deb_name: str, version: str, source: str | None = None,
                      release: tuple[str, str] | None = None) -> list[Match]:
        """Every match, each carrying its distro verdict. Callers drop `m.suppressed`."""
        out: dict[str, Match] = {}
        for product in self.products_for(deb_name):
            for c in self._product_rows(product):
                if c["cve_id"] in out:
                    continue
                if ver.in_range(version, c["vs"], c["vsi"], c["ve"], c["vee"]):
                    m = self._enrich(product, version, c)
                    v = self.distro_verdict(deb_name, version, source, release, c["cve_id"])
                    if v.get("verdict") == "no_verdict":
                        v = self._silence(v, c, m.kev)
                    m.distro = {**v, "matched_by": "nvd"}
                    out[c["cve_id"]] = m
        if release and release in self.distro_coverage:
            src, installed = self._source_of(deb_name, version, source, release)
            listed = self._distro_src(release[0], release[1], src)
            self._meta([c for c in listed if c not in out])
            tag = f"{release[0]}:{release[1]}"
            for cve, v in listed.items():
                if cve in out:            # the NVD path already carries this verdict
                    continue
                verdict = self._judge(v, src, installed, tag, cve)
                if verdict["verdict"] not in ("vulnerable", "no_fix_yet"):
                    continue
                meta = self.cve_meta.get(cve) or {}
                fix = verdict.get("fixed_version")
                rng = f"{src} {installed} < {fix} ({tag} fix)" if fix else f"{src} {installed}: no {tag} fix yet"
                m = self._enrich(src, installed, {"cve_id": cve, "vs": None, "vsi": True, "ve": None, "vee": True,
                                                  "score": meta.get("score"), "sev": meta.get("sev"),
                                                  "vec": meta.get("vec"), "cwe": meta.get("cwe"),
                                                  "desc": meta.get("desc")})
                m.matched_range = rng
                m.distro = {**verdict, "matched_by": "distro", "nvd_record": bool(meta)}
                out[cve] = m
        return list(out.values())

    def distro_verdict(self, deb_name: str, version: str, source: str | None,
                       release: tuple[str, str] | None, cve_id: str) -> dict:
        if not release:
            return {"verdict": "release_unknown",
                    "why": "the host has not reported its OS release, so distro backports were not checked"}
        d, rel = release
        tag = f"{d}:{rel}"
        if release not in self.distro_coverage:
            return {"verdict": "release_not_mirrored", "release": tag,
                    "why": f"no {tag} verdicts in the mirror (feed-sync --feeds distro)"}
        src, installed = self._source_of(deb_name, version, source, release)
        v = self._distro_src(d, rel, src).get(cve_id)
        if not v:
            # The distro tracks this CVE, but under OTHER source packages: positive evidence
            # that NVD's product name matched the wrong software. Reproduced with the full
            # mirror: 20 CVEs in uutils' Rust "coreutils" matched GNU coreutils by name;
            # Debian files them under src:rust-coreutils.
            elsewhere = self._packages_listing(d, rel, cve_id) - {src}
            if elsewhere:
                return {"release": tag, "source_package": src, "installed": installed, "verdict": "other_package",
                        "filed_under": sorted(elsewhere)[:5],
                        "why": f"{tag} files {cve_id} under {', '.join(sorted(elsewhere)[:3])}, not {src}: "
                               f"NVD's product name matched different software"}
            return {"release": tag, "source_package": src, "installed": installed, "verdict": "no_verdict",
                    "why": f"{tag} has no verdict for {cve_id} in source package {src}"}
        return self._judge(v, src, installed, tag, cve_id)

    def _silence(self, v: dict, c: dict, kev: bool) -> dict:
        """An NVD range matched, the release is covered, and the distro lists no verdict for
        this CVE in this source package. For a CVE public longer than DISTRO_LAG_DAYS that
        silence is the distro's answer: in the Trivy/Grype benchmark, every such match was a
        product-name collision (node-tar, Plotly Dash, uutils coreutils, a Cloudflare zlib
        fork) or a version-less NVD entry on a decades-old CVE. Distro-aware scanners drop
        all of them; VYREX keeps the recent ones (the tracker may still be catching up) and
        anything in KEV."""
        pub = c.get("published")
        if isinstance(pub, str):
            try:
                pub = datetime.fromisoformat(pub.replace("Z", "+00:00"))
            except ValueError:
                pub = None
        if pub is not None and pub.tzinfo is None:
            pub = pub.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - pub).days if pub else None
        if kev or age is None or age <= DISTRO_LAG_DAYS:
            return {**v, "verdict": "no_verdict", "unconfirmed": True,
                    "why": v["why"] + ("" if age is None else f"; public {age} day(s), the distro may not have triaged it yet")}
        return {**v, "verdict": "distro_silent",
                "why": f"public {age} days and {v['release']} lists no {v['source_package']} entry: NVD's "
                       f"entry matched by product name only (name collision or a version-less record)"}

    def _judge(self, v: dict, src: str, installed: str, tag: str, cve_id: str) -> dict:
        out = {"release": tag, "source_package": src, "installed": installed}
        if v["status"] == "not_affected":
            return {**out, "verdict": "not_affected", "why": f"{tag} says {src} was never affected"}
        if v["status"] == "fixed" and v["fixed_version"]:
            if ver.dpkg_compare(installed, _comparable_fix(tag, installed, v["fixed_version"])) >= 0:
                return {**out, "verdict": "fixed_in_distro", "fixed_version": v["fixed_version"],
                        "why": f"{tag} fixed {cve_id} in {src} {v['fixed_version']}; installed {installed}"}
            return {**out, "verdict": "vulnerable", "fixed_version": v["fixed_version"],
                    "why": f"installed {installed} is older than the {tag} fix {v['fixed_version']}"}
        # Kept: the distro's own triage (Debian "urgency unimportant" / "no DSA: Minor issue",
        # Ubuntu "priority negligible") goes with it for the analyst and the labelling rubric.
        return {**out, "verdict": "no_fix_yet", "distro_triage": v.get("note"),
                "why": f"{tag} has not released a fix for {cve_id} in {src}"
                       + (f" ({v['note']})" if v.get("note") else "")}

    def _enrich(self, product: str, version: str, c: dict) -> Match:
        rng = _range_str(c["vs"], c["vsi"], c["ve"], c["vee"])
        e = self.epss.get(c["cve_id"], {})
        k = self.kev.get(c["cve_id"])
        return Match(
            cve_id=c["cve_id"],
            product=product,
            matched_range=f"{product} {version} ∈ {rng}",
            cvss_score=float(c["score"]) if c["score"] is not None else None,
            cvss_severity=c["sev"],
            cvss_vector=c["vec"],
            description=c["desc"],
            epss=e.get("epss"),
            epss_percentile=e.get("percentile"),
            kev=k is not None,
            kev_due_date=k["due_date"] if k else None,
            exploit_refs=self.exploit.get(c["cve_id"], []),
            cwe=c.get("cwe"),
        )


def _comparable_fix(tag: str, installed: str, fixed: str) -> str:
    """Canonical's OVAL gives ONE fix version per source package, and it can carry an epoch
    that belongs to only one of the source's binaries: util-linux's fix is 1:2.37.2-4ubuntu2
    because bsdutils is 1:..., while libblkid1 and libmount1 have no epoch at all. Against
    those siblings the epoch makes the fix unreachable (every version sorts below "1:"),
    which reported long-fixed CVEs on a fully patched host (eval/bench_matcher.py). A real
    epoch bump would appear on the binary itself, so an epoch the installed binary does not
    have is dropped. Debian's tracker gives SOURCE versions and is compared as published."""
    if tag.startswith("ubuntu:") and ":" in fixed and ":" not in installed:
        return fixed.split(":", 1)[1]
    return fixed


def _range_str(vs, vsi, ve, vee) -> str:
    if not vs and not ve:
        return "any version"
    lo = "" if not vs else (f"[{vs}" if vsi else f"({vs}")
    hi = "" if not ve else (f"{ve})" if vee else f"{ve}]")
    return f"{lo or '(-inf'}, {hi or '+inf)'}"
