"""Unit tests for the compliance engine.

Pins the pass/fail/partial/not_applicable logic per rule, and the honesty property
the docstring promises: rules whose evidence we don't collect return not_applicable
rather than a false pass.
"""
import compliance
from compliance import FAIL, NA, PARTIAL, PASS, State, evaluate_asset


def _state(pkgs=(), os=None, listening=None, users=None, kernel=None) -> State:
    return State(os=os or {"name": "Debian GNU/Linux", "version": "12"},
                 pkg_names=set(pkgs), kernel=kernel, listening=list(listening or []),
                 users=list(users or []))


def _run(rule_id, state) -> dict:
    return {r["rule_id"]: r for r in evaluate_asset(state)}[rule_id]


def test_all_rules_return_valid_status():
    results = evaluate_asset(_state(pkgs={"auditd"}))
    assert len(results) == len(compliance.RULES)
    assert all(r["status"] in (PASS, FAIL, PARTIAL, NA) for r in results)


def test_auditd_pass_and_fail():
    assert _run("CIS-4.1.1", _state(pkgs={"auditd"}))["status"] == PASS
    assert _run("CIS-4.1.1", _state(pkgs=set()))["status"] == FAIL


def test_firewall_detects_any_known_package():
    assert _run("CIS-3.5.1", _state(pkgs={"nftables"}))["status"] == PASS
    assert _run("CIS-3.5.1", _state(pkgs={"ufw"}))["status"] == PASS
    assert _run("CIS-3.5.1", _state(pkgs={"vim"}))["status"] == FAIL


def test_logging_partial_on_systemd_only():
    assert _run("CIS-4.2.1", _state(pkgs={"rsyslog"}))["status"] == PASS
    assert _run("CIS-4.2.1", _state(pkgs={"systemd"}))["status"] == PARTIAL
    assert _run("CIS-4.2.1", _state(pkgs=set()))["status"] == FAIL


def test_insecure_services_flagged():
    assert _run("CIS-2.1.1", _state(pkgs={"telnetd"}))["status"] == FAIL
    assert _run("CIS-2.1.1", _state(pkgs={"nginx"}))["status"] == PASS


def test_plaintext_ports():
    assert _run("CIS-3.1.1", _state(listening=[{"port": "23"}]))["status"] == FAIL   # telnet
    assert _run("CIS-3.1.1", _state(listening=[{"port": "443"}]))["status"] == PASS


def test_approved_os_matching():
    assert _run("ORG-POL-001", _state(os={"name": "Ubuntu", "version": "22.04"}))["status"] == PASS
    assert _run("ORG-POL-001", _state(os={"name": "Arch Linux", "version": "rolling"}))["status"] == FAIL


def test_remote_root_login():
    assert _run("ORG-POL-002", _state(users=[{"user": "root", "host": "10.0.0.9"}]))["status"] == FAIL
    assert _run("ORG-POL-002", _state(users=[{"user": "alice", "host": "10.0.0.9"}]))["status"] == PASS
    # the host was asked and nobody is logged in
    assert _run("ORG-POL-002", _state(users=[]))["status"] == PASS


def test_a_host_that_said_nothing_passes_nothing():
    """A network sensor passed "no remote root logins" and "no telnet port" on the live copy,
    because an empty answer and no answer looked the same."""
    s = State(os={}, pkg_names=set(), kernel=None, listening=[], users=[], inventory_complete=False, observed=False)
    got = {r["rule_id"]: r["status"] for r in evaluate_asset(s)}
    assert set(got.values()) == {NA}, got


def test_a_library_every_debian_has_is_not_apparmor():
    assert _run("CIS-1.3.1", _state(pkgs={"libselinux1", "bash"}))["status"] == FAIL
    assert _run("CIS-1.3.1", _state(pkgs={"apparmor"}))["status"] == PASS
    off = _state(pkgs={"apparmor"})
    off.settings = {"apparmor_enabled": "N"}
    assert _run("CIS-1.3.1", off)["status"] == FAIL          # installed and switched off


def test_uncollected_evidence_is_not_applicable_not_false_pass():
    assert _run("CIS-5.2.7", _state(pkgs={"openssh-server"}))["status"] == NA


def test_settings_the_agent_read_are_judged():
    s = _state()
    s.settings = {"ssh_server": "present", "permitrootlogin": "prohibit-password", "permitemptypasswords": "no", "passwd_mode": "0644", "shadow_mode": "0644", "pass_max_days": "99999"}
    got = {r["rule_id"]: r["status"] for r in evaluate_asset(s)}
    assert (got["CIS-5.2.7"], got["CIS-5.2.9"], got["CIS-6.1.1"], got["CIS-6.1.5"], got["CIS-5.4.1"]) == (FAIL, PASS, PASS, FAIL, FAIL)
    s.settings = {"ssh_server": "present", "permitrootlogin": "no", "shadow_mode": "0640", "pass_max_days": "-1"}
    got = {r["rule_id"]: r["status"] for r in evaluate_asset(s)}
    assert (got["CIS-5.2.7"], got["CIS-6.1.5"], got["CIS-5.4.1"], got["CIS-6.1.1"]) == (PASS, PASS, FAIL, NA)
    s.settings = {"ssh_server": "absent"}
    assert _run("CIS-5.2.7", s)["status"] == NA


def test_evidence_and_remediation_present():
    r = _run("CIS-3.5.1", _state(pkgs=set()))
    assert r["remediation"] and isinstance(r["evidence"], dict)
    assert r["benchmark"].startswith("CIS")


# ------------------------------------------------ absence needs a complete list ---
def test_without_a_complete_inventory_absence_is_unknown_not_a_failure():
    """Before: a host that had sent NO package inventory (only flows / IDS / FIM) failed
    'auditd installed', 'firewall', 'automatic updates'... in the evidence chain."""
    s = _state(pkgs=())
    s.inventory_complete = False
    got = {r["rule_id"]: r["status"] for r in evaluate_asset(s)}
    for rid, st in got.items():
        assert st != FAIL or rid.endswith("plaintext_ports") or "os" in rid, (rid, st)
    absence_rules = [r for r in evaluate_asset(s) if r["evidence"].get("inventory_complete") is False]
    assert len(absence_rules) >= 6 and all(r["status"] == NA for r in absence_rules)


def test_a_present_insecure_package_fails_even_from_partial_data():
    s = _state(pkgs=("telnetd",))
    s.inventory_complete = False
    r = {x["rule_id"]: x for x in evaluate_asset(s)}
    insecure = [x for k, x in r.items() if x["evidence"].get("insecure_packages") is not None]
    assert insecure and insecure[0]["status"] == FAIL
