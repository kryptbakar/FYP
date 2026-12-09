"""Distro backports in CVE matching (matcher.distro_verdict, domains.assess_application).

The false positive this fixes, reproduced live: an up-to-date Debian 12 host reported
CVE-2023-4911 ("Looney Tunables", KEV) on libc6 2.36-9+deb12u14. Debian fixed it at
2.36-9+deb12u3, but NVD's range is upstream glibc [2.34, 2.39) and "2.36" never leaves it.

Verdict data below is the REAL distro data (the feed-sync seed was cut from the Debian
Security Tracker and Canonical's jammy OVAL). The rule under test: only a positive distro
verdict removes a match; missing data never does.
"""
from __future__ import annotations

import domains
from matcher import Matcher, detect_release, parse_source

BOOKWORM = ("debian", "bookworm")
JAMMY = ("ubuntu", "jammy")


def _matcher() -> Matcher:
    m = Matcher()
    nvd = {"score": 7.8, "sev": "HIGH", "vec": None, "cwe": None, "desc": "test"}
    m.by_product = {
        "glibc": [{"cve_id": "CVE-2023-4911", "vs": "2.34", "vsi": True, "ve": "2.39", "vee": True, **nvd}],
        "openssl": [{"cve_id": "CVE-2023-0286", "vs": "3.0.0", "vsi": True, "ve": "3.0.8", "vee": True, **nvd}],
        "bash": [{"cve_id": "CVE-2022-3715", "vs": None, "vsi": True, "ve": "5.3", "vee": True, **nvd}],
        "zlib": [{"cve_id": "CVE-2022-37434", "vs": None, "vsi": True, "ve": "1.2.12", "vee": True, **nvd}],
    }
    m.alias = {"libc6": "glibc", "libssl3": "openssl", "zlib1g": "zlib"}
    m.distro_coverage = {BOOKWORM, JAMMY}
    m.distro_fix = {
        ("debian", "bookworm", "glibc", "CVE-2023-4911"): {"status": "fixed", "fixed_version": "2.36-9+deb12u3"},
        ("debian", "bookworm", "bash", "CVE-2022-3715"): {"status": "fixed", "fixed_version": "5.2-1"},
        ("debian", "bookworm", "zlib", "CVE-2022-37434"): {"status": "fixed", "fixed_version": "1:1.2.11.dfsg-4.1"},
        ("ubuntu", "jammy", "openssl", "CVE-2023-0286"): {"status": "fixed", "fixed_version": "3.0.2-0ubuntu1.8"},
        ("ubuntu", "jammy", "glibc", "CVE-2023-4911"): {"status": "open", "fixed_version": None,
                                                         "note": "ubuntu priority high"},
    }
    m.distro_bin = {("ubuntu", "jammy", "libssl3"): "openssl", ("ubuntu", "jammy", "libc6"): "glibc"}
    return m


def _one(m, name, version, source=None, release=BOOKWORM):
    got = m.match_package(name, version, source, release)
    assert len(got) == 1, got
    return got[0]


# ------------------------------------------------------- the false positives ---
def test_patched_debian_glibc_is_no_longer_reported():
    v = _one(_matcher(), "libc6", "2.36-9+deb12u14", "glibc")
    assert v.suppressed and v.distro["verdict"] == "fixed_in_distro"
    assert v.distro["fixed_version"] == "2.36-9+deb12u3"


def test_patched_ubuntu_openssl_is_no_longer_reported():
    """host-lab-01's package, had it reported its release; Ubuntu's binary map finds the source."""
    v = _one(_matcher(), "libssl3", "3.0.2-0ubuntu1.15", None, JAMMY)
    assert v.suppressed and v.distro["source_package"] == "openssl"


def test_fix_versions_compare_with_dpkg_rules_not_upstream_numbers():
    """deb12u14 > deb12u3 numerically; and the source version from osquery is used when the
    binary was rebuilt (bash 5.2.15-2+b13 is source 5.2.15-2)."""
    assert _one(_matcher(), "bash", "5.2.15-2+b13", "bash (5.2.15-2)").distro["installed"] == "5.2.15-2"
    assert _one(_matcher(), "bash", "5.2.15-2+b13", "bash (5.2.15-2)").suppressed


# ---------------------------------------------- what must STILL be reported ---
def test_an_unpatched_build_is_still_reported_with_the_fix_to_install():
    v = _one(_matcher(), "libc6", "2.36-9+deb12u1", "glibc")
    assert not v.suppressed and v.distro["verdict"] == "vulnerable"
    assert v.distro["fixed_version"] == "2.36-9+deb12u3"


def test_epoch_in_the_fix_version_is_respected():
    """Debian's zlib fix is 1:1.2.11.dfsg-4.1 (epoch 1). Epoch outranks everything, so an
    epoch-0 version is older however high its upstream part; with the epoch it passes."""
    assert not _one(_matcher(), "zlib1g", "1.2.11.dfsg-2", "zlib").suppressed
    assert _one(_matcher(), "zlib1g", "1:1.2.11.dfsg-5", "zlib").suppressed


def test_no_fix_released_yet_is_reported():
    v = _one(_matcher(), "libc6", "2.35-0ubuntu3.1", None, JAMMY)
    assert not v.suppressed and v.distro["verdict"] == "no_fix_yet"
    assert v.distro["distro_triage"] == "ubuntu priority high", "the distro's own rating travels with it"


def test_missing_data_never_suppresses():
    m = _matcher()
    assert _one(m, "libc6", "2.36-9+deb12u14", "glibc", None).distro["verdict"] == "release_unknown"
    assert _one(m, "libc6", "2.36-9+deb12u14", "glibc", ("debian", "trixie")).distro["verdict"] == \
        "release_not_mirrored"
    m.distro_fix.pop(("debian", "bookworm", "glibc", "CVE-2023-4911"))
    v = _one(m, "libc6", "2.36-9+deb12u14", "glibc")
    assert not v.suppressed and v.distro["verdict"] == "no_verdict"


def test_another_releases_verdict_is_never_borrowed():
    """Jammy's openssl fix must not clear a bookworm host (different version lines)."""
    v = _one(_matcher(), "libssl3", "3.0.2-0ubuntu1.15", "openssl", BOOKWORM)
    assert not v.suppressed and v.distro["verdict"] == "no_verdict"


def test_not_affected_suppresses():
    m = _matcher()
    m.distro_fix[("debian", "bookworm", "glibc", "CVE-2023-4911")] = {"status": "not_affected",
                                                                     "fixed_version": None}
    assert _one(m, "libc6", "2.36-9", "glibc").suppressed


# ------------------------------------------------------------ the findings ---
def test_assess_application_leaves_out_and_reports_suppressed_matches():
    pkgs = [{"name": "libc6", "version": "2.36-9+deb12u14", "source": "glibc"},
            {"name": "bash", "version": "5.2.15-2+b13", "source": "bash (5.2.15-2)"},
            {"name": "zlib1g", "version": "1.2.11.dfsg-2", "source": "zlib"}]
    gone: list[dict] = []
    found = domains.assess_application("h1", pkgs, _matcher(), BOOKWORM, gone)
    assert [f["cve_id"] for f in found] == ["CVE-2022-37434"]
    assert found[0]["evidence"]["distro"]["verdict"] == "vulnerable"
    assert {g["cve_id"] for g in gone} == {"CVE-2023-4911", "CVE-2022-3715"}
    fp = domains._finding("h1", "application", "CVE-2023-4911", title="t", severity="HIGH",
                          package_name="libc6")["fingerprint"]
    assert fp in {g["fingerprint"] for g in gone}, "must address the finding an earlier run created"


# ------------------------------------------------------- inputs from osquery ---
def test_release_detection_from_osquery_os_version():
    assert detect_release({"platform": "debian", "codename": "bookworm"}) == BOOKWORM
    assert detect_release({"name": "Debian GNU/Linux", "version": "12 (bookworm)"}) == BOOKWORM
    assert detect_release({"platform": "ubuntu", "version": "22.04.4 LTS (Jammy Jellyfish)"}) == JAMMY
    assert detect_release({"platform": "ubuntu", "version": "22.04"}) == JAMMY
    assert detect_release({"platform": "rhel", "codename": "plow"}) is None
    assert detect_release(None) is None
    assert detect_release({}) is None


def test_source_field_parsing():
    assert parse_source("glibc") == ("glibc", None)
    assert parse_source("util-linux (2.38.1-5+deb12u3)") == ("util-linux", "2.38.1-5+deb12u3")
    assert parse_source("") == (None, None)
    assert parse_source(None) == (None, None)


# ------------------------------------------------- scanner results' assets ---
def test_a_nuclei_result_belongs_to_the_host_its_url_names():
    """Before: every result went to the one --asset (scan-target-01), so Log4Shell on
    app-gw-02 was filed against another host: a contradiction no labeller can resolve."""
    import scanners
    rec = {"template-id": "CVE-2021-44228", "host": "http://app-gw-02:8000",
           "matched-at": "http://app-gw-02:8000/", "type": "http",
           "info": {"name": "Log4Shell", "severity": "critical",
                    "classification": {"cve-id": ["CVE-2021-44228"]}}}
    assert scanners.nuclei_asset(rec, "scan-target-01") == "app-gw-02"
    (f,) = scanners.parse_nuclei([rec], "scan-target-01", _matcher())
    assert f["asset_id"] == "app-gw-02"
    for weird in ({"host": ""}, {"host": "http://localhost:8080"}, {"host": "not a url"}):
        assert scanners.nuclei_asset(weird, "scan-target-01") == "scan-target-01"


# ----------------------------------------- "not installed" needs a complete list ---
def test_no_absence_claims_from_a_host_that_sent_no_complete_inventory():
    """Before: lab-vm-01, soc-sensor-01 and wazuh-monitored-01 had sent no package list at
    all and were each reported 'auditd not installed', 'no firewall', 'no auto-updates'."""
    assert domains.assess_system("h", set(), None, inventory_complete=False) == []
    assert domains.assess_system("h", {"openssl"}, None) == [], "the default is the safe one"
    partial = domains.assess_system("h", {"telnetd"}, None, inventory_complete=False)
    assert [f["rule_id"] for f in partial] == ["sys.insecure_service.telnetd"]
    full = {f["rule_id"] for f in domains.assess_system("h", {"openssl"}, None, inventory_complete=True)}
    assert {"sys.auditd_missing", "sys.no_firewall", "sys.no_auto_updates"} <= full


# ------------------------------------------------------- distro-first matching ---
def test_a_cve_the_distro_lists_is_found_even_with_no_nvd_product_mapping():
    """Before, a package reached CVEs only through NVD's product name (17 curated aliases):
    systemd, perl, tar, sqlite3... were never matched at all. The distro lists them per
    SOURCE package, which is how distro-aware scanners work."""
    m = _matcher()
    m.distro_fix[("debian", "bookworm", "systemd", "CVE-2023-7008")] = {
        "status": "fixed", "fixed_version": "252.21-1~deb12u1", "note": None}
    m.cve_meta["CVE-2023-7008"] = {"score": 5.9, "sev": "MEDIUM", "vec": None, "cwe": None, "desc": "resolved"}
    (hit,) = m.match_package("libsystemd0", "252.17-1~deb12u1", "systemd", BOOKWORM)
    assert hit.cve_id == "CVE-2023-7008" and hit.distro["matched_by"] == "distro"
    assert hit.distro["verdict"] == "vulnerable" and hit.cvss_score == 5.9
    assert m.match_package("libsystemd0", "252.30-1~deb12u2", "systemd", BOOKWORM) == [], "fixed: nothing"


def test_the_same_cve_from_nvd_and_the_distro_is_one_finding():
    pk = [{"name": "libc6", "version": "2.36-9+deb12u1", "source": "glibc"}]
    found = domains.assess_application("h", pk, _matcher(), BOOKWORM, [])
    assert [f["cve_id"] for f in found] == ["CVE-2023-4911"]


def test_binary_to_source_comes_from_the_distro_when_the_agent_does_not_say():
    m = _matcher()
    m.distro_fix[("ubuntu", "jammy", "openssl", "CVE-2024-0727")] = {
        "status": "fixed", "fixed_version": "3.0.2-0ubuntu1.14", "note": None}
    got = {x.cve_id for x in m.match_package("libssl3", "3.0.2-0ubuntu1.12", None, JAMMY)}
    assert "CVE-2024-0727" in got


def test_unfixed_cves_are_reported_only_when_they_matter():
    """A Debian host lists hundreds of unfixed CVEs, most rated by Debian itself as
    unimportant; reporting all of them is the alert fatigue VYREX exists to cut."""
    m = _matcher()
    for cve, note, score in (("CVE-X-1", "urgency unimportant", 9.8), ("CVE-X-2", "no DSA: Minor issue", 4.0),
                             ("CVE-X-3", "not yet triaged", 7.5), ("CVE-2023-4911", "urgency unimportant", 2.0)):
        m.distro_fix[("debian", "bookworm", "bash", cve)] = {"status": "open", "fixed_version": None, "note": note}
        m.cve_meta[cve] = {"score": score, "sev": None, "vec": None, "cwe": None, "desc": "d"}
    m.kev["CVE-2023-4911"] = {"due_date": None}
    m.by_product = {}                       # distro path only
    hits = {x.cve_id: x for x in m.match_package("bash", "5.2.15-2", "bash", BOOKWORM)}
    keep = {c for c, x in hits.items() if domains.report_unfixed(x, "significant")}
    assert keep == {"CVE-X-3", "CVE-2023-4911"}, "high CVSS, or KEV even if the distro calls it unimportant"
    assert {c for c, x in hits.items() if domains.report_unfixed(x, "all")} == set(hits)
    assert not {c for c, x in hits.items() if domains.report_unfixed(x, "none")}


def test_a_cve_the_distro_files_under_another_package_is_a_name_collision():
    """Reproduced on the full NVD mirror: 20 CVEs in uutils' Rust 'coreutils' matched GNU
    coreutils by product name on a fully patched Debian 12 host. Debian files them under
    src:rust-coreutils, which is positive evidence they do not apply."""
    m = _matcher()
    m.by_product["coreutils"] = [{"cve_id": "CVE-2026-35359", "vs": None, "vsi": True, "ve": None, "vee": True,
                                  "score": 7.0, "sev": "HIGH", "vec": None, "cwe": None, "desc": "uutils cp"}]
    m.distro_fix[("debian", "bookworm", "rust-coreutils", "CVE-2026-35359")] = {
        "status": "open", "fixed_version": None, "note": None}
    (x,) = m.match_package("coreutils", "9.1-1", "coreutils", BOOKWORM)
    assert x.suppressed and x.distro["verdict"] == "other_package"
    assert x.distro["filed_under"] == ["rust-coreutils"]
    del m.distro_fix[("debian", "bookworm", "rust-coreutils", "CVE-2026-35359")]
    (y,) = m.match_package("coreutils", "9.1-1", "coreutils", BOOKWORM)
    assert not y.suppressed and y.distro["verdict"] == "no_verdict", "unknown to the distro: kept, unconfirmed"


def test_issues_the_distro_judged_minor_are_not_urgent_unless_kev():
    m = _matcher()
    m.by_product = {}
    m.distro_fix[("debian", "bookworm", "curl", "CVE-Y-1")] = {"status": "open", "fixed_version": None,
                                                              "note": "no DSA: Minor issue"}
    m.cve_meta["CVE-Y-1"] = {"score": 9.8, "sev": "CRITICAL", "vec": None, "cwe": None, "desc": "d"}
    (x,) = m.match_package("curl", "7.88.1-10+deb12u14", "curl", BOOKWORM)
    assert not domains.report_unfixed(x, "significant") and domains.report_unfixed(x, "all")
    m.kev["CVE-Y-1"] = {"due_date": None}
    (x,) = m.match_package("curl", "7.88.1-10+deb12u14", "curl", BOOKWORM)
    assert domains.report_unfixed(x, "significant")


def test_ubuntu_fixes_compare_the_binary_version_debian_the_source_version():
    """Found by the benchmark: Ubuntu's OVAL fix for util-linux's bsdutils is
    1:2.37.2-4ubuntu2 (binary epoch). Comparing the epoch-less SOURCE version reported 56
    long-fixed CVEs on a fully updated Ubuntu 22.04; Trivy and Grype reported none."""
    m = _matcher()
    m.by_product = {}
    m.distro_fix[("ubuntu", "jammy", "util-linux", "CVE-2021-37600")] = {
        "status": "fixed", "fixed_version": "1:2.37.2-4ubuntu2", "note": None}
    assert m.match_package("bsdutils", "1:2.37.2-4ubuntu3.6", "util-linux (2.37.2-4ubuntu3.6)", JAMMY) == []
    assert m.match_package("libblkid1", "2.37.2-4ubuntu3.6", "util-linux", JAMMY) == [], \
        "a sibling binary without the epoch is still fixed"
    (old,) = m.match_package("libblkid1", "2.37.2-4ubuntu1", "util-linux", JAMMY)
    assert old.distro["verdict"] == "vulnerable", "and an older one is still vulnerable"
    m.distro_fix[("debian", "bookworm", "util-linux", "CVE-2024-28085")] = {
        "status": "fixed", "fixed_version": "2.38.1-5+deb12u1", "note": None}
    assert m.match_package("bsdutils", "1:2.38.1-5+deb12u3", "util-linux (2.38.1-5+deb12u3)", BOOKWORM) == []
    (x,) = m.match_package("bsdutils", "1:2.38.1-5", "util-linux (2.38.1-5)", BOOKWORM)
    assert x.distro["verdict"] == "vulnerable", "Debian: the SOURCE version is what the fix names"



def test_distro_silence_on_an_old_cve_is_its_answer_but_a_new_or_kev_cve_is_kept():
    """Benchmark finding: every NVD-only match on a covered release was a product-name
    collision (node-tar, Plotly Dash, uutils) or a version-less NVD entry on an old CVE."""
    m = _matcher()
    m.by_product["tar"] = [
        {"cve_id": "CVE-2018-20834", "vs": None, "vsi": True, "ve": "2.2.2", "vee": True, "score": 7.5,
         "sev": "HIGH", "vec": None, "cwe": None, "desc": "node-tar", "published": "2019-04-30T19:29:00"},
        {"cve_id": "CVE-2099-0001", "vs": None, "vsi": True, "ve": None, "vee": True, "score": 7.5,
         "sev": "HIGH", "vec": None, "cwe": None, "desc": "brand new",
         "published": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()}]
    got = {x.cve_id: x for x in m.match_package("tar", "1.34+dfsg-1.2+deb12u1", "tar", BOOKWORM)}
    assert got["CVE-2018-20834"].suppressed and got["CVE-2018-20834"].distro["verdict"] == "distro_silent"
    assert not got["CVE-2099-0001"].suppressed and got["CVE-2099-0001"].distro.get("unconfirmed")
    m.kev["CVE-2018-20834"] = {"due_date": None}
    kept = {x.cve_id: x for x in m.match_package("tar", "1.34+dfsg-1.2+deb12u1", "tar", BOOKWORM)}
    assert not kept["CVE-2018-20834"].suppressed, "KEV is never dropped on silence"
    assert not [x for x in m.match_package("tar", "1.34", "tar", None) if x.suppressed], \
        "no release known: nothing is dropped"


def test_scanner_cves_get_epss_from_the_on_demand_lookup():
    """Review finding: EPSS stopped being loaded whole (round 11), and the scanner path still
    read the empty cache, so every Trivy/Nuclei finding was stored without EPSS."""
    import scanners
    m = _matcher()
    asked = []

    def fake_meta(cves):
        asked.extend(cves)
        for c in cves:
            if c == "CVE-2021-44228":
                m.epss[c] = {"epss": 0.97, "percentile": 0.999}
    m._meta = fake_meta
    report = {"Results": [{"Target": "app.jar", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2021-44228", "PkgName": "log4j-core", "InstalledVersion": "2.14.1",
         "Severity": "CRITICAL"}]}]}
    (f,) = scanners.parse_trivy(report, "scan-target-01", m)
    assert "CVE-2021-44228" in asked
    assert f["epss"] == 0.97
