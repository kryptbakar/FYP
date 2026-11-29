"""The distro feed (distro.py, db.load_distro): Debian/Ubuntu fix verdicts for the mirror.

Parser inputs reproduce the real formats as published on 2026-11-29: the Debian Security
Tracker JSON, and Canonical's CVE OVAL (namespaces, criterion comments, dpkginfo test /
object / state, constant_variable binary lists), so the parsers are tested against the
shapes they will meet. DB tests run on the throwaway database in FEED_TEST_DSN
(scripts/test-live.sh feeds) and are skipped otherwise.
"""
from __future__ import annotations

import io
import json
import os
import pathlib

import pytest

import distro

HERE = pathlib.Path(__file__).resolve().parents[1]

TRACKER = {
    "glibc": {
        "CVE-2023-4911": {"releases": {
            "bookworm": {"status": "resolved", "fixed_version": "2.36-9+deb12u3", "urgency": "not yet assigned"},
            "trixie": {"status": "resolved", "fixed_version": "2.37-12"},
            "sid": {"status": "resolved", "fixed_version": "2.37-12"}}},
        "CVE-2010-0001": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "0"}}},
        "CVE-2024-0002": {"releases": {"bookworm": {"status": "open", "urgency": "unimportant"}}},
        "CVE-2025-9999": {"releases": {"bookworm": {"status": "open", "nodsa": "Minor issue"},
                                       "trixie": {"status": "undetermined"}}},
        "TEMP-0000000-ABCDEF": {"releases": {"bookworm": {"status": "open"}}},
    },
}


def test_debian_tracker_statuses():
    rows = {(r["release"], r["cve_id"]): r for r in distro.parse_debian_tracker(TRACKER, {"bookworm", "trixie"})}
    assert rows[("bookworm", "CVE-2023-4911")]["status"] == "fixed"
    assert rows[("bookworm", "CVE-2023-4911")]["fixed_version"] == "2.36-9+deb12u3"
    assert rows[("bookworm", "CVE-2010-0001")]["status"] == "not_affected", "fixed_version 0 = never affected"
    assert rows[("bookworm", "CVE-2025-9999")]["status"] == "open"
    assert rows[("bookworm", "CVE-2025-9999")]["note"] == "no DSA: Minor issue"
    assert rows[("trixie", "CVE-2025-9999")]["status"] == "open", "undetermined is not a fix"
    assert rows[("bookworm", "CVE-2024-0002")]["note"] == "urgency unimportant", "Debian's triage is kept"
    assert not any(r[1].startswith("TEMP-") for r in rows), "no CVE to match against"
    assert not any(r[0] == "sid" for r in rows), "only the requested releases"


OVAL = """<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
 xmlns:ind-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent"
 xmlns:linux-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
 <definitions>
  <definition id="oval:com.ubuntu.jammy:def:100" class="inventory" version="1">
   <metadata><title>Check that Ubuntu 22.04 LTS (jammy) is installed.</title></metadata>
   <criteria><criterion test_ref="oval:com.ubuntu.jammy:tst:100" comment="The host is part of the unix family." /></criteria>
  </definition>
  <definition id="oval:com.ubuntu.jammy:def:202302860000000" class="vulnerability" version="1">
   <metadata>
    <title>CVE-2023-0286 on Ubuntu 22.04 LTS (jammy) - high</title>
    <reference source="CVE" ref_id="CVE-2023-0286" ref_url="https://www.cve.org/CVERecord?id=CVE-2023-0286" />
    <reference source="USN" ref_id="USN-5844-1" ref_url="https://ubuntu.com/security/notices/USN-5844-1" />
   </metadata>
   <criteria>
    <extend_definition applicability_check="true" definition_ref="oval:com.ubuntu.jammy:def:100" comment="Ubuntu 22.04 LTS (jammy) is installed" />
    <criteria operator="OR">
     <criterion test_ref="oval:com.ubuntu.jammy:tst:1" comment="openssl source package in jammy, is affected and has been fixed (note: '3.0.2-0ubuntu1.8')." />
     <criterion test_ref="oval:com.ubuntu.jammy:tst:9" comment="kernel 'linux' version comparison" />
    </criteria>
   </criteria>
  </definition>
  <definition id="oval:com.ubuntu.jammy:def:202345000000000" class="vulnerability" version="1">
   <metadata>
    <title>CVE-2025-4500 on Ubuntu 22.04 LTS (jammy) - medium</title>
    <reference source="CVE" ref_id="CVE-2025-4500" ref_url="x" />
   </metadata>
   <criteria>
    <criterion test_ref="oval:com.ubuntu.jammy:tst:2" comment="glibc source package in jammy might be affected and may need fixing." />
   </criteria>
  </definition>
 </definitions>
 <tests>
  <linux-def:dpkginfo_test id="oval:com.ubuntu.jammy:tst:1" version="1" check="at least one" comment="Does the 'openssl' package exist?">
   <linux-def:object object_ref="oval:com.ubuntu.jammy:obj:1" />
   <linux-def:state state_ref="oval:com.ubuntu.jammy:ste:1" />
  </linux-def:dpkginfo_test>
  <linux-def:dpkginfo_test id="oval:com.ubuntu.jammy:tst:2" version="1" check="at least one" comment="Does the 'glibc' package exist?">
   <linux-def:object object_ref="oval:com.ubuntu.jammy:obj:2" />
  </linux-def:dpkginfo_test>
  <ind-def:variable_test id="oval:com.ubuntu.jammy:tst:9" version="1" check="all" comment="kernel 'linux' version comparison" />
 </tests>
 <objects>
  <linux-def:dpkginfo_object id="oval:com.ubuntu.jammy:obj:1" version="1" comment="The 'openssl' package binaries">
   <linux-def:name var_ref="oval:com.ubuntu.jammy:var:1" var_check="at least one" />
  </linux-def:dpkginfo_object>
  <linux-def:dpkginfo_object id="oval:com.ubuntu.jammy:obj:2" version="1" comment="The 'glibc' package binaries">
   <linux-def:name var_ref="oval:com.ubuntu.jammy:var:2" var_check="at least one" />
  </linux-def:dpkginfo_object>
 </objects>
 <states>
  <linux-def:dpkginfo_state id="oval:com.ubuntu.jammy:ste:1" version="1" comment="The binary package version is less than '3.0.2-0ubuntu1.8'">
   <linux-def:evr datatype="debian_evr_string" operation="less than">3.0.2-0ubuntu1.8</linux-def:evr>
  </linux-def:dpkginfo_state>
 </states>
 <variables>
  <constant_variable id="oval:com.ubuntu.jammy:var:1" version="1" datatype="string" comment="The 'openssl' package binaries">
   <value>libssl3</value><value>openssl</value>
  </constant_variable>
  <constant_variable id="oval:com.ubuntu.jammy:var:2" version="1" datatype="string" comment="The 'glibc' package binaries">
   <value>libc6</value><value>libc-bin</value>
  </constant_variable>
 </variables>
</oval_definitions>"""


def test_ubuntu_oval_fixed_open_and_binary_map():
    fixes, bins = distro.parse_ubuntu_oval(io.BytesIO(OVAL.encode()), "jammy")
    by = {(r["package"], r["cve_id"]): r for r in fixes}
    assert by[("openssl", "CVE-2023-0286")] == {
        "distro": "ubuntu", "release": "jammy", "package": "openssl", "cve_id": "CVE-2023-0286",
        "status": "fixed", "fixed_version": "3.0.2-0ubuntu1.8", "note": None}
    assert by[("glibc", "CVE-2025-4500")]["status"] == "open"
    assert by[("glibc", "CVE-2025-4500")]["note"] == "ubuntu priority medium", "from the definition title"
    assert len(fixes) == 2, "the release check and the kernel variable_test are not package verdicts"
    assert {(b["binary_name"], b["source"]) for b in bins} == {
        ("libssl3", "openssl"), ("openssl", "openssl"), ("libc6", "glibc"), ("libc-bin", "glibc")}


def test_release_list_is_validated():
    assert distro.parse_releases("debian:bookworm, ubuntu:jammy") == {"debian": {"bookworm"}, "ubuntu": {"jammy"}}
    for bad in ("redhat:9", "debian:12", "ubuntu:../../etc"):
        with pytest.raises(ValueError):
            distro.parse_releases(bad)


def test_seed_fixture_is_consistent_with_the_nvd_seed():
    seed = json.loads((HERE / "fixtures" / "distro_seed.json").read_text())
    nvd = {c["cve_id"] for c in json.loads((HERE / "fixtures" / "nvd_seed.json").read_text())}
    assert seed["fixes"] and {r["cve_id"] for r in seed["fixes"]} <= nvd
    assert all(r["status"] in distro.STATUSES for r in seed["fixes"])
    assert all(r["fixed_version"] for r in seed["fixes"] if r["status"] == "fixed")
    glibc = [r for r in seed["fixes"] if r["cve_id"] == "CVE-2023-4911" and r["release"] == "bookworm"]
    assert glibc[0]["fixed_version"] == "2.36-9+deb12u3", "the reproduced false positive's real fix"


# ------------------------------------------------------------------- DB ----
DSN = os.environ.get("FEED_TEST_DSN", "")
needs_db = pytest.mark.skipif(not DSN, reason="needs FEED_TEST_DSN (scripts/test-live.sh feeds)")


def _row(rel, pkg, cve, status="fixed", fixed="1.0-1"):
    return {"distro": "debian", "release": rel, "package": pkg, "cve_id": cve, "status": status,
            "fixed_version": fixed if status == "fixed" else None, "note": None}


@pytest.fixture()
def conn():
    import db
    c = db.connect(DSN)
    db.ensure_schema(c)
    for t in ("distro_fixes", "distro_binaries", "distro_coverage"):
        c.execute(f"DELETE FROM {t} WHERE release LIKE 'testrel%%'")
    yield c
    c.close()


def _verdicts(c, rel):
    return {(p, cve): (s, f) for p, cve, s, f in c.execute(
        "SELECT package, cve_id, status, fixed_version FROM distro_fixes WHERE release=%s", (rel,))}


@needs_db
def test_a_full_sync_replaces_the_release_so_withdrawn_verdicts_do_not_linger(conn):
    import db
    db.load_distro(conn, [_row("testrel", "glibc", "CVE-1"), _row("testrel", "bash", "CVE-2")], [], "online")
    db.load_distro(conn, [_row("testrel", "glibc", "CVE-1", fixed="1.0-2")], [], "cache")
    assert _verdicts(conn, "testrel") == {("glibc", "CVE-1"): ("fixed", "1.0-2")}
    cov = conn.execute("SELECT rows, mode FROM distro_coverage WHERE release='testrel'").fetchone()
    assert cov == (1, "cache")


@needs_db
def test_seed_never_wipes_what_a_real_sync_loaded(conn):
    import db
    db.load_distro(conn, [_row("testrel2", "glibc", "CVE-1"), _row("testrel2", "bash", "CVE-2")], [], "online")
    db.load_distro(conn, [_row("testrel2", "zlib", "CVE-3", status="open")], [], "seed")
    assert set(_verdicts(conn, "testrel2")) == {("glibc", "CVE-1"), ("bash", "CVE-2"), ("zlib", "CVE-3")}


@needs_db
def test_duplicate_rows_and_binaries_load(conn):
    import db
    rows = [_row("testrel3", "glibc", "CVE-1"), _row("testrel3", "glibc", "CVE-1")]
    bins = [{"distro": "debian", "release": "testrel3", "binary_name": "libc6", "source": "glibc"}] * 2
    assert db.load_distro(conn, rows, bins, "online") == 2
    assert conn.execute("SELECT source FROM distro_binaries WHERE release='testrel3'").fetchall() == [("glibc",)]


# --------------------------------------------------------------------- KEV ----
def test_the_kev_seed_holds_only_real_catalogue_entries():
    """runc (CVE-2024-21626) and xz (CVE-2024-3094) were in the seed but are not in KEV;
    every system under test read that flag, so the corpus fed them a wrong fact."""
    seed = json.loads((HERE / "fixtures" / "kev_seed.json").read_text())
    ids = {v["cveID"] for v in seed["vulnerabilities"]}
    assert not ids & {"CVE-2024-21626", "CVE-2024-3094"}
    assert {"CVE-2022-22965", "CVE-2023-34362"} <= ids


def _kev(cve):
    return {"cve_id": cve, "vendor": "v", "product": "p", "name": "n", "date_added": "2024-01-01",
            "due_date": "2024-01-22", "known_ransomware": "Unknown", "notes": ""}


@needs_db
def test_a_full_kev_sync_drops_entries_the_catalogue_no_longer_has(conn):
    import db
    conn.execute("DELETE FROM kev WHERE cve_id LIKE 'CVE-TEST-%%'")
    db.upsert_kev(conn, [_kev("CVE-TEST-1"), _kev("CVE-TEST-2")])
    db.replace_kev(conn, [_kev("CVE-TEST-2")])
    got = {r[0] for r in conn.execute("SELECT cve_id FROM kev")}
    assert got == {"CVE-TEST-2"}, "replace means the catalogue's content exactly"
    with pytest.raises(ValueError):
        db.replace_kev(conn, [])
    conn.execute("DELETE FROM kev WHERE cve_id LIKE 'CVE-TEST-%%'")


# ------------------------------------------------------------- full NVD ------
def _cve(cid, product, end):
    return {"cve_id": cid, "published": "2024-01-01T00:00:00", "last_modified": "2024-01-02T00:00:00",
            "cvss_score": 7.5, "cvss_severity": "HIGH", "cvss_vector": "CVSS:3.1/AV:N", "cwe": "CWE-79",
            "description": "d", "affected": [{"vendor": "v", "product": product, "version_start": None,
                                              "version_start_incl": True, "version_end": end,
                                              "version_end_excl": True}]}


@needs_db
def test_bulk_load_upserts_cves_and_replaces_their_ranges(conn):
    import db
    conn.execute("DELETE FROM nvd_cve WHERE cve_id LIKE 'CVE-TESTBULK-%%'")
    assert db.bulk_load_cves(conn, [_cve("CVE-TESTBULK-1", "OpenSSL", "3.0.8"), _cve("CVE-TESTBULK-2", "zlib", "1.2.12")]) == 2
    db.bulk_load_cves(conn, [_cve("CVE-TESTBULK-1", "openssl", "3.0.9")])   # NVD revised the range
    rows = conn.execute("SELECT cve_id, product, version_end FROM nvd_affected WHERE cve_id LIKE 'CVE-TESTBULK-%%' "
                        "ORDER BY 1").fetchall()
    assert rows == [("CVE-TESTBULK-1", "openssl", "3.0.9"), ("CVE-TESTBULK-2", "zlib", "1.2.12")], \
        "ranges replaced per CVE; product stored lowercase (the matcher looks it up that way)"
    conn.execute("DELETE FROM nvd_cve WHERE cve_id LIKE 'CVE-TESTBULK-%%'")


def test_nvd_pages_are_retried_not_fatal(monkeypatch):
    import fetchers
    calls = []

    class R:
        def __init__(self, code, body):
            self.status_code, self._b, self.request = code, body, None

        def json(self):
            return self._b

        def raise_for_status(self):
            pass

    class C:
        def get(self, *a, **k):
            calls.append(1)
            return R(403, {}) if len(calls) == 1 else R(200, {"totalResults": 1, "vulnerabilities": [
                {"cve": {"id": "CVE-1", "descriptions": [], "metrics": {}, "configurations": []}}]})
    monkeypatch.setattr(fetchers.time, "sleep", lambda s: None)
    pages = list(fetchers.iter_nvd_pages(C(), None))
    assert len(calls) == 2 and pages[0][1] == 1 and pages[0][2][0]["cve_id"] == "CVE-1"


@needs_db
def test_bulk_epss_load_upserts(conn):
    import db
    conn.execute("DELETE FROM epss WHERE cve_id LIKE 'CVE-TESTEP-%%'")
    rows = [{"cve_id": "CVE-TESTEP-1", "epss": 0.5, "percentile": 0.9, "score_date": "2026-11-29"}]
    assert db.bulk_load_epss(conn, rows) == 1
    db.bulk_load_epss(conn, [{**rows[0], "epss": 0.7}])
    assert float(conn.execute("SELECT epss FROM epss WHERE cve_id='CVE-TESTEP-1'").fetchone()[0]) == 0.7
    conn.execute("DELETE FROM epss WHERE cve_id LIKE 'CVE-TESTEP-%%'")
