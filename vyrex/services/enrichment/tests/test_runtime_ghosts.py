"""Ghost vulnerabilities and runtime tiers (A1/A2: domains.assess_runtime, apply_runtime_tiers).

The case under test, with the REAL Debian verdict: Looney Tunables (CVE-2023-4911, KEV) was
fixed in bookworm at glibc 2.36-9+deb12u3. The host's libc6 is upgraded to 2.36-9+deb12u14,
so the package matcher (and Trivy, and Grype) correctly reports nothing. But nginx started
before the upgrade and still maps the replaced libc: it runs 2.36-9+deb12u1, which IS
vulnerable. That is a ghost.
"""
from __future__ import annotations

import domains
from matcher import Matcher

BOOKWORM = ("debian", "bookworm")


def _matcher() -> Matcher:
    m = Matcher()
    nvd = {"score": 7.8, "sev": "HIGH", "vec": None, "cwe": None, "desc": "test"}
    m.by_product = {
        "glibc": [{"cve_id": "CVE-2023-4911", "vs": "2.34", "vsi": True, "ve": "2.39", "vee": True, **nvd}],
        "zlib": [{"cve_id": "CVE-2022-37434", "vs": None, "vsi": True, "ve": "1.2.12", "vee": True, **nvd}],
    }
    m.alias = {"libc6": "glibc", "zlib1g": "zlib"}
    m.distro_coverage = {BOOKWORM}
    m.distro_fix = {
        ("debian", "bookworm", "glibc", "CVE-2023-4911"): {"status": "fixed", "fixed_version": "2.36-9+deb12u3"},
        ("debian", "bookworm", "zlib", "CVE-2022-37434"): {"status": "fixed", "fixed_version": "1:1.2.11.dfsg-4.1"},
    }
    m.distro_bin = {}
    return m


PACKAGES = [{"name": "libc6", "version": "2.36-9+deb12u14", "source": "glibc"},
            {"name": "zlib1g", "version": "1:1.2.13.dfsg-1", "source": "zlib"},
            {"name": "bash", "version": "5.2.15-2+b13", "source": "bash"}]

NGINX = {"pid": 100, "comm": "nginx", "exe": "/usr/sbin/nginx", "lib": "/usr/lib/x86_64-linux-gnu/libc.so.6",
         "old_version": "2.36-9+deb12u1", "new_version": "2.36-9+deb12u14"}
RUNTIME = [
    {"package": "libc6", "processes": 2, "comms": ["cron", "nginx"], "ports": [443], "listening": True,
     "deleted": True, "ghosts": [NGINX], "libs": ["/usr/lib/x86_64-linux-gnu/libc.so.6"]},
    {"package": "zlib1g", "processes": 1, "comms": ["cron"], "ports": [], "listening": False,
     "deleted": False, "ghosts": [], "libs": ["/usr/lib/x86_64-linux-gnu/libz.so.1"]},
]


def test_package_matching_alone_calls_the_host_patched():
    assert domains.assess_application("h", PACKAGES[:1], _matcher(), BOOKWORM, []) == []


def test_ghost_finding_names_the_cve_the_running_process_still_has():
    found = domains.assess_runtime("h", RUNTIME, PACKAGES, _matcher(), BOOKWORM)
    assert [f["cve_id"] for f in found] == ["CVE-2023-4911"]
    g = found[0]
    assert g["rule_id"] == "runtime/ghost/CVE-2023-4911" and g["package_version"] == "2.36-9+deb12u1"
    rt = g["evidence"]["runtime"]
    assert rt["ghost"] and rt["in_memory"] == "2.36-9+deb12u1" and rt["on_disk"] == "2.36-9+deb12u14"
    assert rt["ports"] == [443] and g["runtime_tier"] == "listening"
    assert "nginx" in g["title"]
    assert g["dedup_key"] != domains._finding("h", "application", "CVE-2023-4911", title="t", severity="HIGH",
                                              cve_id="CVE-2023-4911")["dedup_key"], \
        "not fused with the (resolved) package finding of the same CVE"


def test_listening_is_judged_by_the_processes_running_old_code():
    """cron still maps the old libc but listens on nothing; nginx (which listens) restarted."""
    cron = {**NGINX, "pid": 200, "comm": "cron", "ports": []}
    rt = [{**RUNTIME[0], "ghosts": [cron]}]          # package row still lists port 443 (nginx)
    g = domains.assess_runtime("h", rt, PACKAGES, _matcher(), BOOKWORM)[0]
    assert g["runtime_tier"] == "loaded" and g["evidence"]["runtime"]["ports"] == []


def test_a_cve_the_running_version_never_had_is_not_a_ghost():
    """Old version already past the distro fix: the upgrade fixed nothing that was running."""
    rt = [{**RUNTIME[0], "ghosts": [{**NGINX, "old_version": "2.36-9+deb12u5"}]}]
    assert domains.assess_runtime("h", rt, PACKAGES, _matcher(), BOOKWORM) == []


def test_unknown_running_version_is_reported_without_inventing_cves():
    rt = [{**RUNTIME[0], "ghosts": [{**NGINX, "old_version": ""}]}]
    found = domains.assess_runtime("h", rt, PACKAGES, _matcher(), BOOKWORM)
    assert len(found) == 1 and found[0]["rule_id"] == "runtime/ghost-unversioned" and found[0]["cve_id"] is None
    assert found[0]["severity"] == "LOW"


def test_no_runtime_snapshot_means_no_ghosts_and_unknown_tiers():
    assert domains.assess_runtime("h", None, PACKAGES, _matcher(), BOOKWORM) == []
    f = [domains._finding("h", "application", "CVE-1", title="t", severity="HIGH", package_name="bash")]
    domains.apply_runtime_tiers(f, domains.runtime_index(None))
    assert f[0].get("runtime_tier") is None, "not observed is not 'not loaded'"


def test_tiers_installed_loaded_listening_and_ghost_details_survive():
    idx = domains.runtime_index(RUNTIME)
    fs = [domains._finding("h", "application", f"CVE-{p}", title="t", severity="HIGH", package_name=p)
          for p in ("libc6", "zlib1g", "bash")]
    ghosts = domains.assess_runtime("h", RUNTIME, PACKAGES, _matcher(), BOOKWORM)
    domains.apply_runtime_tiers(fs + ghosts, idx)
    assert [f["runtime_tier"] for f in fs] == ["listening", "loaded", "installed"]
    assert fs[1]["evidence"]["runtime"]["comms"] == ["cron"]
    assert ghosts[0]["evidence"]["runtime"]["ghost"] is True, "tiering must not overwrite the ghost evidence"


def test_the_observation_window_is_recorded_per_package():
    idx = domains.runtime_index(RUNTIME)
    window = {"days": 7, "snapshots": 150, "since": "2026-11-24T00:00:00+00:00", "loaded_in": {"zlib1g": 150}}
    fs = [domains._finding("h", "application", f"CVE-{p}", title="t", severity="HIGH", package_name=p)
          for p in ("zlib1g", "bash")]
    domains.apply_runtime_tiers(fs, idx, window)
    assert fs[0]["evidence"]["runtime"]["window"]["loaded_in"] == 150
    assert fs[1]["evidence"]["runtime"]["window"] == {"days": 7, "snapshots": 150,
                                                      "since": "2026-11-24T00:00:00+00:00", "loaded_in": 0}
