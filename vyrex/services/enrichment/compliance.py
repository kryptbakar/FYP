"""Rule-based compliance engine: CIS-Benchmark-style + org-policy checks evaluated
against an asset's osquery state, producing pass / fail / partial / not_applicable.

Honest about data: a rule whose question nobody asked this host returns `not_applicable`,
never a pass. (Until 2026-12-27 three rules passed a host that had sent nothing at all, and
the AppArmor rule passed every Debian host, because libselinux1 is on all of them.) Each result is written with a
hash-chained evidence record (see evidence.py) for audit traceability.

This is a representative starter benchmark, not the full CIS Debian 12 set — the
rule shape is what matters; more rules are pure data.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

PASS, FAIL, PARTIAL, NA = "pass", "fail", "partial", "not_applicable"

APPROVED_OS = {
    ("debian gnu/linux", "12"), ("ubuntu", "22.04"), ("ubuntu", "24.04"),
    ("debian gnu/linux", "11"), ("rocky linux", "9"),
}
FIREWALL = {"nftables", "ufw", "iptables", "iptables-persistent", "firewalld"}
TIME_SYNC = {"chrony", "ntp", "ntpsec", "systemd-timesyncd"}
INSECURE = {"telnetd", "telnet", "inetutils-telnetd", "rsh-server", "rsh-client",
            "talk", "talkd", "tftpd", "tftpd-hpa", "xinetd", "nis"}


@dataclass
class State:
    os: dict
    pkg_names: set[str]
    kernel: dict | None
    listening: list[dict]
    users: list[dict]
    # True only when pkg_names is a COMPLETE package list (an agent inventory snapshot that
    # arrived whole, db.inventory_for). Absence ("auditd not installed") can only be shown
    # from a complete list; from partial or no inventory it is unknown, not a failure.
    inventory_complete: bool = True
    # False: this host never answered an inventory question (a network sensor, a Wazuh-only host).
    # Then "no such port is open" and "nobody logged in" are not findings but ignorance.
    observed: bool = True
    settings: dict = field(default_factory=dict)      # the agent's host_settings row (agent/settings.go)


def _absence(s: "State", result: tuple[str, str, dict]) -> tuple[str, str, dict]:
    """A result that rests on a package being ABSENT holds only for a complete package list.
    Otherwise it is not_applicable: unknown, which is neither a failure nor a pass."""
    if s.inventory_complete:
        return result
    return (NA, "no complete package inventory from this host, so absence cannot be shown",
            {**result[2], "inventory_complete": False})


@dataclass
class Rule:
    id: str
    benchmark: str
    title: str
    severity: str
    remediation: str
    check: Callable[[State], tuple[str, str, dict]]


def _has(state: State, *names: str) -> bool:
    return bool(state.pkg_names & set(names))


# --------------------------------------------------------------- rules -------
def _auditd(s: State):
    if "auditd" in s.pkg_names:
        return PASS, "auditd installed", {"auditd_installed": True}
    return _absence(s, (FAIL, "auditd not installed — no host audit trail", {"auditd_installed": False}))


def _firewall(s: State):
    present = sorted(s.pkg_names & FIREWALL)
    if present:
        return PASS, f"firewall present: {present}", {"firewall_packages": present}
    return _absence(s, (FAIL, "no host firewall package installed", {"firewall_packages": []}))


def _apparmor(s: State):
    if str(s.settings.get("apparmor_enabled", "")).upper() == "N":
        return FAIL, "AppArmor is switched off in the kernel", {"apparmor_enabled": "N"}
    if _has(s, "apparmor", "selinux-basics", "selinux-policy-default"):
        return PASS, "MAC framework present", {"mac_present": True}
    return _absence(s, (FAIL, "no AppArmor/SELinux package present", {"mac_present": False}))


def _timesync(s: State):
    present = sorted(s.pkg_names & TIME_SYNC)
    if present:
        return PASS, f"time sync present: {present}", {"time_sync_packages": present}
    return _absence(s, (FAIL, "no time-synchronization service installed", {"time_sync_packages": []}))


def _logging(s: State):
    if "rsyslog" in s.pkg_names:
        return PASS, "rsyslog installed", {"logging": "rsyslog"}
    if "systemd" in s.pkg_names:
        return PARTIAL, "systemd present (journald likely active) — verify persistent logging", {"logging": "journald?"}
    return _absence(s, (FAIL, "no system logging package detected", {"logging": "none"}))


def _insecure_services(s: State):
    offenders = sorted(s.pkg_names & INSECURE)
    if offenders:            # presence: true whatever else the list is missing
        return FAIL, f"insecure packages present: {offenders}", {"insecure_packages": offenders}
    return _absence(s, (PASS, "no legacy/cleartext service packages installed", {"insecure_packages": []}))


def _plaintext_ports(s: State):
    if not s.observed:
        return NA, "this host has not said which ports are open", {"data": "unavailable"}
    bad = sorted({int(p["port"]) for p in s.listening if str(p.get("port")) in ("21", "23", "512", "513", "514")}
                 ) if s.listening else []
    return (PASS if not bad else FAIL,
            "no telnet/ftp/r-services listening" if not bad else f"cleartext service ports listening: {bad}",
            {"plaintext_ports": bad, "ports_observed": len(s.listening or [])})


def _auto_updates(s: State):
    if "unattended-upgrades" in s.pkg_names:
        return PASS, "unattended-upgrades installed", {"unattended_upgrades": True}
    return _absence(s, (FAIL, "automatic security updates not configured", {"unattended_upgrades": False}))


def _approved_os(s: State):
    if not s.os.get("name"):
        return NA, "this host has not said which system it runs", {"data": "unavailable"}
    name = (s.os.get("name") or "").lower()
    ver = (s.os.get("version") or "").split(" ")[0].lower()
    ok = any(name == n and ver.startswith(v) for (n, v) in APPROVED_OS)
    return (PASS if ok else FAIL,
            f"{s.os.get('name')} {s.os.get('version')} is an approved platform" if ok
            else f"{s.os.get('name')} {s.os.get('version')} is not on the approved-OS list",
            {"os": s.os})


def _remote_root(s: State):
    remote_root = [u for u in (s.users or []) if u.get("user") == "root" and u.get("host") not in ("", "-", None)]
    if not s.observed:
        return NA, "this host has not said who is logged in", {"data": "unavailable"}
    if not s.users:
        return PASS, "no interactive logins observed", {"logins": 0}
    return (PASS if not remote_root else FAIL,
            "no remote root logins" if not remote_root else f"{len(remote_root)} remote root login(s) observed",
            {"remote_root_logins": len(remote_root)})


def _ssh_root_login(s: State):
    v = s.settings.get("permitrootlogin")
    if s.settings.get("ssh_server") == "absent":
        return NA, "no SSH server on this host", {"ssh_server": "absent"}
    if not v:
        return NA, "the agent could not read the SSH server's settings", {"data": "unavailable"}
    return (PASS if v == "no" else FAIL), ("root cannot log in over SSH" if v == "no" else f"PermitRootLogin is {v}"), {"permit_root_login": v}


def _ssh_empty_passwords(s: State):
    v = s.settings.get("permitemptypasswords")
    if s.settings.get("ssh_server") == "absent":
        return NA, "no SSH server on this host", {"ssh_server": "absent"}
    if not v:
        return NA, "the agent could not read the SSH server's settings", {"data": "unavailable"}
    return (PASS if v == "no" else FAIL), ("accounts without a password cannot log in" if v == "no" else "accounts without a password may log in over SSH"), {"permit_empty_passwords": v}


def _mode(s: State, key: str, most: int, what: str):
    v = s.settings.get(key)
    if not v:
        return NA, f"the agent could not look at {what}", {"data": "unavailable"}
    ok = int(v, 8) & ~most == 0
    return (PASS if ok else FAIL), f"{what} has mode {v}" + ("" if ok else f", more than {most:04o} allows"), {"mode": v}


def _password_age(s: State):
    v = str(s.settings.get("pass_max_days") or "")
    if not v.lstrip("-").isdigit():
        return NA, "PASS_MAX_DAYS is not set or could not be read", {"data": "unavailable"}
    ok = 0 < int(v) <= 365
    return (PASS if ok else FAIL), f"a password lives {v} days" + ("" if ok else ", the benchmark allows 365"), {"pass_max_days": int(v)}


RULES: list[Rule] = [
    Rule("CIS-4.1.1", "CIS Debian 12 §4.1", "Ensure auditd is installed", "MEDIUM",
         "apt-get install auditd audispd-plugins", _auditd),
    Rule("CIS-3.5.1", "CIS Debian 12 §3.5", "Ensure a host firewall is installed", "MEDIUM",
         "apt-get install nftables && configure default-deny", _firewall),
    Rule("CIS-1.3.1", "CIS Debian 12 §1.3", "Ensure a MAC framework (AppArmor) is installed", "MEDIUM",
         "apt-get install apparmor apparmor-utils && enable profiles", _apparmor),
    Rule("CIS-2.3.1", "CIS Debian 12 §2.3", "Ensure time synchronization is in use", "LOW",
         "apt-get install chrony && enable the service", _timesync),
    Rule("CIS-4.2.1", "CIS Debian 12 §4.2", "Ensure system logging is configured", "MEDIUM",
         "apt-get install rsyslog OR ensure journald persistent storage", _logging),
    Rule("CIS-2.1.1", "CIS Debian 12 §2.1", "Ensure legacy/cleartext services are not installed", "HIGH",
         "apt-get purge telnetd rsh-server tftpd xinetd nis", _insecure_services),
    Rule("CIS-3.1.1", "CIS Debian 12 §3.1", "Ensure cleartext service ports are not listening", "HIGH",
         "disable/remove telnet/ftp/r-services", _plaintext_ports),
    Rule("CIS-1.9", "CIS Debian 12 §1.9", "Ensure automatic security updates are enabled", "LOW",
         "apt-get install unattended-upgrades && dpkg-reconfigure", _auto_updates),
    Rule("ORG-POL-001", "Org Policy", "Host runs an approved/supported OS", "MEDIUM",
         "migrate to an approved, vendor-supported distribution/version", _approved_os),
    Rule("ORG-POL-002", "Org Policy", "No remote root logins", "HIGH",
         "disable remote root login; use sudo with named accounts", _remote_root),
    Rule("CIS-5.2.7", "CIS Debian 12 §5.2", "Ensure SSH PermitRootLogin is disabled", "HIGH",
         "set 'PermitRootLogin no' in sshd_config", _ssh_root_login),
    Rule("CIS-5.2.9", "CIS Debian 12 §5.2", "Ensure SSH PermitEmptyPasswords is disabled", "HIGH",
         "set 'PermitEmptyPasswords no' in sshd_config", _ssh_empty_passwords),
    Rule("CIS-5.4.1", "CIS Debian 12 §5.4", "Ensure password expiration is 365 days or less", "LOW",
         "set PASS_MAX_DAYS 365 in /etc/login.defs and run chage for existing accounts", _password_age),
    Rule("CIS-6.1.1", "CIS Debian 12 §6.1", "Ensure permissions on /etc/passwd are configured", "MEDIUM",
         "chmod 644 /etc/passwd", lambda s: _mode(s, "passwd_mode", 0o644, "/etc/passwd")),
    Rule("CIS-6.1.5", "CIS Debian 12 §6.1", "Ensure permissions on /etc/shadow are configured", "HIGH",
         "chmod 640 /etc/shadow", lambda s: _mode(s, "shadow_mode", 0o640, "/etc/shadow")),
]


def evaluate_asset(state: State) -> list[dict]:
    results = []
    for r in RULES:
        status, rationale, evidence = r.check(state)
        results.append({
            "rule_id": r.id, "benchmark": r.benchmark, "title": r.title,
            "severity": r.severity, "status": status, "rationale": rationale,
            "remediation": r.remediation, "evidence": evidence,
        })
    return results
