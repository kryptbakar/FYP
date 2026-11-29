"""Generate the AI-drafted label file for the 63-case corpus (cases-20260829T102410Z).

Usage (from vyrex/):  python eval/ai_draft_labels.py "$PWD"

Every label follows docs/LABELLING-RUBRIC.md rubric-v1, §3 decision order, applied to the
frozen case CSV only (no investigation, triage or agent output was opened). Facts checked
against public sources on 2026-11-28 are cited in research_notes.
"""
import csv
import datetime as dt
import pathlib
import sys

REPO = pathlib.Path(sys.argv[1])
STAMP = "20260829T102410Z"
CASES = REPO / f"eval/cases/cases-{STAMP}.csv"
OUT = REPO / f"eval/labels/ai-draft-labels-{STAMP}.csv"
LABELLER = "claude-opus-5-5 (AI draft, NOT a human label)"
NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

KEV = "CISA KEV catalogue v2026.11.27"
EPSS = "FIRST EPSS 2026-11-27"
DST = "Debian security tracker (fetched 2026-11-28)"

# Signals, named after rubric §9 ranks 1-6.
MAL, KEVS, REACH, CRIT, CORR, SEV = ("confirmed_malicious", "known_exploitation", "reachability",
                                     "asset_criticality", "corroboration", "intrinsic_severity")

# case_id: (disposition, severity, confidence, rule, signals, rationale, gaps, research, flags)
L = {}


def lab(cid, disp, sev, conf, rule, signals, rationale, gaps="", research="", flags=""):
    L[cid] = dict(disposition=disp, severity=sev, confidence=conf, rule_fired=rule,
                  deciding_signals=";".join(signals), rationale=rationale,
                  evidence_gaps=gaps, research_notes=research, flags=flags)


# ---------------- host-lab-01: disposable lab workstation, crit 0.25, internal, not exposed ---
lab(1, "DISMISS", "LOW", "certain", "§3.2 / §6 false positive", [SEV],
    "The installed build already contains the fix. Ubuntu 22.04 fixed CVE-2023-0286 in openssl "
    "3.0.2-0ubuntu1.8; this host runs 3.0.2-0ubuntu1.15, a later build of the same package. The "
    "scanner matched the upstream version 3.0.2 and ignored the distro backport.",
    research="Ubuntu USN-5844-1: jammy libssl3/openssl fixed in 3.0.2-0ubuntu1.8. "
             f"Not in KEV ({KEV}); {EPSS} 0.052.",
    flags="scanner_false_positive")
for cid, what in ((2, "auditd missing"), (3, "no host firewall"), (4, "no unattended-upgrades")):
    lab(cid, "MONITOR", "LOW", "probable", "§3.4 / §5 compliance drift", [CRIT, REACH],
        f"Real configuration drift ({what}) with no attack path, on a disposable, internal, "
        "low-criticality lab workstation that is rebuilt from image. Track it; nobody needs "
        "interrupting today.",
        flags="possible_accepted_risk" if cid == 4 else "")
for cid in (5, 145):
    tool = "agent" if cid == 5 else "Sigma"
    lab(cid, "MONITOR", "HIGH", "uncertain", "§3.4 / §5 noisy-but-plausible detection",
        [REACH, CRIT, SEV],
        f"Single-tool ({tool}) port heuristic: outbound TCP/4444 with no destination address and "
        "no process recorded. Port 4444 is suspicious, not malicious by nature, and the host is a "
        "low-value internal lab workstation. If it were a real reverse shell the impact would be "
        "HIGH: a foothold inside the network.",
        gaps="Destination IP (for an IOC lookup), the process that opened the socket, and how "
             "long the connection lasted.",
        flags="context_escalation_possible: the same host has 4444 flows that MISP confirms "
              "(cases 4290/5215 and 4292/5214). Read as part of the host's incident, this "
              "would be ESCALATE."
              + (" Possible duplicate of one of 4293-4299, but it cannot be told which."
                 if cid == 145 else ""))

# ---------------- scan-target-01: staging, internet-exposed, crit 0.55 -------------------------
lab(11, "ESCALATE", "CRITICAL", "probable", "§3.3 / §4 confirmed malicious", [MAL, REACH, SEV],
    "liblzma 5.6.0 is the xz supply-chain backdoor build: malicious code by design, not a coding "
    "bug. It targets sshd remote authentication, and the host is internet-reachable. Act now: "
    "downgrade, then treat the host as possibly compromised.",
    gaps="Whether sshd runs and links liblzma through libsystemd on x86-64; sshd auth logs since "
         "the package was installed.",
    research=f"NOT in KEV ({KEV}); the corpus kev=True is wrong. Debian: only unstable carried "
             "5.6.x and was reverted in 5.6.1+really5.4.5-1 (DSA-5649-1); stable releases "
             f"were never affected. {EPSS} 0.31.",
    flags="corpus_kev_field_wrong")
lab(12, "DISMISS", "HIGH", "certain", "§3.2 / §6 false positive", [KEVS, SEV],
    "False positive. Debian bookworm fixed Looney Tunables in glibc 2.36-9+deb12u3, the exact "
    "version installed. A vulnerable version would have been ESCALATE (KEV), so the dismissal "
    "rests entirely on the fix version.",
    research=f"{DST}: bookworm fixed 2.36-9+deb12u3 (DSA-5514-1). In KEV since 2023-11-21.",
    flags="scanner_false_positive")
lab(13, "ESCALATE", "HIGH", "certain", "§3.3 / §4 KEV on a reachable asset", [KEVS, REACH, SEV],
    "PwnKit is in KEV with known ransomware use. The installed build is the unpatched one. It is "
    "a local privilege escalation, but the same host has an internet-facing RCE (case 27), so "
    "the precondition of local code execution is plausibly met.",
    gaps="Whether pkexec still has the setuid bit.",
    research=f"KEV 2022-06-27 (ransomware: Known). {DST}: fixed 0.105-31+deb11u1 / 0.105-31.1; "
             "0.105-31 is vulnerable.")
lab(14, "ESCALATE", "HIGH", "certain", "§3.3 / §4 KEV on a reachable asset", [KEVS, REACH, SEV],
    "Dirty Pipe is in KEV, and this is the last unfixed bullseye kernel build (the fix landed in "
    "5.10.92-2). Local root on an internet-facing host that also has a remote RCE finding.",
    gaps="Is this the RUNNING kernel or only the installed package?",
    research=f"KEV 2022-04-25. {DST}: bullseye fixed 5.10.92-2 (DSA-5092-1).")
lab(15, "ESCALATE", "HIGH", "probable", "§3.3 / §4 KEV on a reachable asset", [KEVS, REACH, SEV],
    "nf_tables use-after-free, in KEV with known ransomware use. ABI 6.1.0-17 predates the "
    "bookworm fix (6.1.76-1). Same chaining argument as cases 13 and 14.",
    gaps="Running kernel version; whether unprivileged user namespaces are enabled (the public "
         "exploit needs them).",
    research=f"KEV 2024-05-30 (ransomware: Known). {DST}: bookworm fixed 6.1.76-1; ABI 6.1.0-17 "
             "is an earlier 6.1.x build.")
lab(16, "MONITOR", "HIGH", "probable", "§3.4 / §5 real, no exploitation signal", [KEVS, CRIT, SEV],
    "The runc container escape is real and the installed build is unpatched, but it is NOT in "
    "KEV. Exploiting it needs a malicious image or an exec with an attacker-chosen working "
    "directory. Not exploited in the wild, and the asset is staging rather than critical, so "
    "MONITOR and patch.",
    gaps="Whether this host runs untrusted images.",
    research=f"NOT in KEV ({KEV}); the corpus kev=True is wrong. {DST}: bookworm fixed "
             f"1.1.5+ds1-1+deb12u1 (DSA-5615-1). {EPSS} 0.12.",
    flags="corpus_kev_field_wrong")
lab(17, "ESCALATE", "MEDIUM", "probable", "§3.3 / §4 KEV on a reachable asset", [KEVS, REACH, SEV],
    "HTTP/2 Rapid Reset is in KEV and was exploited at record scale. The installed nghttp2 is "
    "unpatched and the host is internet-reachable, so the KEV rule fires. The impact is "
    "denial of service on staging, so severity is MEDIUM.",
    gaps="Whether nghttp2 backs an HTTP/2 SERVER on an exposed port, or is only a client library.",
    research=f"KEV 2023-10-10. {DST}: bookworm fixed 1.52.0-1+deb12u1. {EPSS} 0.94.",
    flags="rubric_tension: the KEV rule escalates a staging DoS, a human may reasonably say "
          "MONITOR")
lab(18, "MONITOR", "MEDIUM", "probable", "§3.4 / §5", [KEVS, CRIT, SEV],
    "Real (curl before the bookworm fix) but not in KEV. It is only reachable when curl uses a "
    "SOCKS5 proxy in hostname mode with an attacker-influenced URL. Patch on the normal cycle.",
    research=f"Not in KEV. {EPSS} 0.18 (98th percentile, worth watching). {DST}: bookworm fixed "
             "7.88.1-10+deb12u4 (DSA-5523-1). NVD rates it 9.8; the corpus shows 8.2.")
lab(19, "MONITOR", "MEDIUM", "probable", "§3.4 / §5", [KEVS, SEV],
    "Real (zlib before the fix) but only applications that call inflateGetHeader are affected. "
    "Not in KEV.",
    gaps="Which processes on the host call inflateGetHeader.",
    research=f"{DST}: bullseye fixed 1:1.2.11.dfsg-2+deb11u2 (DSA-5218-1). Not in KEV.")
lab(20, "MONITOR", "MEDIUM", "probable", "§3.4 / §5", [KEVS, SEV],
    "Upstream 3.0.2 is vulnerable (fixed in 3.0.8), but exploiting it needs CRL checking enabled "
    "AND an attacker who supplies both the certificate and the CRL. Not in KEV.",
    gaps="The version string '3.0.2-0' matches no distro build, so a vendor backport cannot be "
         "ruled out (compare case 1, where one exists).",
    research=f"Not in KEV. {EPSS} 0.052.")
lab(21, "MONITOR", "LOW", "probable", "§3.4 / §5", [SEV],
    "Local only: needs a setuid program that uses ncurses plus an attacker-controlled terminfo. "
    "The installed build predates the fix.",
    research=f"{DST}: unstable fixed 6.4-3; 6.3-2 predates it. Not in KEV.")
lab(22, "MONITOR", "LOW", "probable", "§3.4 / §5", [SEV],
    "CPAN.pm skips TLS verification. It only matters if someone installs Perl modules from CPAN "
    "on this host over a path an attacker can intercept.",
    research=f"{DST}: bookworm fixed 5.36.0-7+deb12u3. Not in KEV.")
lab(23, "DISMISS", "MEDIUM", "probable", "§3.2 / §6 not applicable", [SEV],
    "Not applicable. The bug is in MiniZip, which the zlib1g binary package does not contain: "
    "Debian does not build contrib/minizip from src:zlib, and ships MiniZip separately. The "
    "scanner matched the source-package version.",
    research=f"{DST}: bookworm zlib <ignored> 'contrib/minizip not built and src:zlib not "
             "producing binary packages'. MiniZip ships as src:minizip.",
    flags="scanner_false_positive")
lab(24, "DISMISS", "LOW", "certain", "§3.2 / §6 false positive", [SEV],
    "False positive. The fix is in e2fsprogs 1.46.6, and the installed 1.47.0-2 is the version "
    "Debian bookworm lists as fixed.",
    research=f"{DST}: bookworm 1.47.0-2 fixed; upstream fix commit ab51d587 (1.46.6).",
    flags="scanner_false_positive")
lab(25, "DISMISS", "MEDIUM", "certain", "§3.2 / §6 false positive", [SEV],
    "False positive. OpenSSL 3.0.9 is the release that FIXES CVE-2023-2650 (advisory "
    "2023-05-30), and Debian lists 3.0.9-1 as the fixed version.",
    research=f"{DST}: unstable fixed 3.0.9-1; fix commit 423a2bc7 (openssl-3.0.9).",
    flags="scanner_false_positive")
lab(26, "MONITOR", "LOW", "probable", "§3.4 / §5", [SEV],
    "The installed version predates Debian's fix, but the vendor disputes the CVE: it needs the "
    "legacy SAX1 interface with custom callbacks, and the outcome is a DoS crash at most.",
    research=f"{DST}: bookworm fixed 2.9.14+dfsg-1.3~deb12u2; NVD note records the vendor "
             "dispute. Not in KEV.")
lab(27, "ESCALATE", "CRITICAL", "certain", "§3.3 / §4 KEV on a reachable asset",
    [KEVS, REACH, SEV],
    "The Log4Shell template MATCHED, meaning the scanner confirmed the behaviour rather than "
    "guessing from a version string. In KEV with known ransomware use, unauthenticated remote "
    "code execution, internet-exposed host.",
    gaps="The URL names app-gw-02, not scan-target-01: confirm which host actually answered.",
    research=f"KEV 2021-12-10 (ransomware: Known). {EPSS} 1.00.",
    flags="target_hostname_mismatch")
lab(28, "ESCALATE", "CRITICAL", "probable", "§3.3 / §4 KEV on a reachable asset",
    [KEVS, REACH, SEV],
    "The Spring4Shell template matched on an internet-reachable web app. The corpus says not "
    "KEV, but CISA added it on 2022-04-04, so the KEV rule fires on research rather than on the "
    "case field.",
    gaps="The URL names web-prod-03, which suggests PRODUCTION, while the asset record says staging.",
    research=f"KEV 2022-04-04 ({KEV}); the corpus kev=False is wrong. {EPSS} 0.89.",
    flags="corpus_kev_field_wrong;target_hostname_mismatch")
lab(29, "ESCALATE", "CRITICAL", "probable", "§3.3 / §4 KEV on a reachable asset",
    [KEVS, REACH, SEV],
    "The MOVEit Transfer SQL-injection template matched. This is the Cl0p mass-exploitation bug "
    "behind large data-theft campaigns, and it is in KEV with known ransomware use (the corpus "
    "says not KEV).",
    gaps="The URL names mail-gw-01, not the asset hostname.",
    research=f"KEV 2023-06-02 (ransomware: Known); the corpus kev=False is wrong. {EPSS} 0.81.",
    flags="corpus_kev_field_wrong;target_hostname_mismatch")
lab(30, "MONITOR", "LOW", "probable", "§3.4 / §5", [SEV],
    "Exposed API documentation is an information disclosure, not a vulnerability by itself. "
    "Note that 'api:8000/docs' is the compose service name of VYREX's own API.",
    flags="possible_accepted_risk")
lab(31, "MONITOR", "MEDIUM", "probable", "§3.4 / §5", [REACH, SEV],
    "An exposed .git directory lets anyone rebuild the source and its history, which often "
    "contain credentials. No exploitation signal and the asset is not critical, so MONITOR, at "
    "the high end.",
    gaps="Whether the history contains secrets. Dumping the repo would settle the severity.",
    flags="rubric_tension: many SOCs fix internet-exposed .git the same day.")
lab(32, "MONITOR", "LOW", "probable", "§3.4 / §5", [SEV],
    "phpinfo() leaks configuration (paths, modules, sometimes environment variables): "
    "reconnaissance value only.")
lab(33, "MONITOR", "HIGH", "uncertain", "§3.4 / §5 (rubric-literal)", [REACH, CRIT, SEV],
    "The scanner logged in with default credentials to an internet-reachable admin console. That "
    "is a demonstrated takeover path, but none of the four §4 criteria holds literally: not a "
    "CVE, no malicious activity, single tool, and asset criticality 0.55 is not 'critical'. "
    "MONITOR by the rubric; severity HIGH.",
    gaps="The URL names vpn-edge-01. If that is a VPN edge device, the asset is critical and "
         "this becomes ESCALATE.",
    flags="rubric_tension: almost any SOC would ESCALATE default admin credentials on the "
          "internet; target_hostname_mismatch")
lab(34, "MONITOR", "LOW", "probable", "§3.4 / §5", [SEV],
    "A wildcard CORS origin lets other sites READ unauthenticated responses. Browsers refuse "
    "credentialed requests with '*', so session-bound data is not exposed.",
    gaps="Whether Access-Control-Allow-Credentials is also set, or the origin is reflected.")

# ---------------- compliance drift on the other three hosts -----------------------------------
for cid, sev in ((221, "MEDIUM"), (222, "MEDIUM"), (223, "MEDIUM")):
    lab(cid, "MONITOR", sev, "probable", "§3.4 / §5 compliance drift", [CRIT, REACH],
        "Configuration drift on the SOC's own sensor (criticality 0.9, restricted). No attack "
        "path today, so MONITOR, but weakening the system that detects attacks raises severity "
        "above the lab hosts.")
for cid, sev in ((229, "MEDIUM"), (230, "MEDIUM"), (231, "LOW")):
    lab(cid, "MONITOR", sev, "probable", "§3.4 / §5 compliance drift", [CRIT, REACH],
        "Drift on an internal production file/identity server (0.7, confidential, not "
        "internet-exposed). Real, no immediate attack path."
        + (" Wazuh FIM partly covers the missing audit trail." if cid == 229 else ""))
for cid, sev in ((3367, "MEDIUM"), (3368, "HIGH"), (3369, "MEDIUM")):
    lab(cid, "MONITOR", sev, "probable", "§3.4 / §5 compliance drift", [CRIT, REACH],
        "Drift on the internet-facing production customer API (0.8). Still no attack path by "
        "itself, so MONITOR."
        + (" With no host firewall on an internet-facing host, every listening service is "
           "exposed: HIGH." if cid == 3368 else ""),
        flags="context_note: the same host has an active C2 incident (3370 cluster), fix during response"
        if cid == 3367 else "")

# ---------------- lab-vm-01 4444 / Cobalt Strike cluster --------------------------------------
TOR = ("185.220.101.45 is a live public Tor relay ('ForPrivacyNET', Tor Onionoo 2026-11-28). "
       "Shared Tor infrastructure makes a 'Cobalt Strike C2' attribution weak in reality, but a "
       "production API connecting to it on 4444 is anomalous either way.")
lab(3370, "ESCALATE", "CRITICAL", "certain", "§3.3 / §4 corroborated serious event + IOC",
    [MAL, CORR, REACH, CRIT],
    "Three tools (agent, Sigma, MISP) describe the same outbound 4444 flow from the "
    "internet-facing production customer API, and the destination matches a C2 indicator. "
    "Compromise of a critical, customer-data host: act now.", research=TOR)
lab(3371, "ESCALATE", "CRITICAL", "probable", "§3.3 / §4 IOC match on a reachable asset",
    [MAL, REACH, CRIT],
    "MISP C2 indicator observed in this host's network flows; the host is internet-facing "
    "production with customer data.",
    gaps="When the indicator was last seen and its source.", research=TOR)
lab(3373, "ESCALATE", "CRITICAL", "probable", "§3.3 / §4 corroborated serious event",
    [MAL, CORR, REACH, CRIT],
    "Sigma reverse-shell-port detection on lab-vm-01. On its own row n_tools=1, but case 3370 "
    "lists Sigma as corroborating the same flow, so it is part of the same confirmed incident.",
    flags="corroboration_understated: its own n_tools field (1) understates what case 3370 shows")
lab(4289, "DISMISS", "CRITICAL", "probable", "§3.2 / §6 duplicate", [MAL],
    "Duplicate of case 3371: same indicator, same MISP event, same asset. Re-emitted after the "
    "clustering fix, which is why this copy carries n_tools=3.",
    flags="duplicate_of:3371")
lab(4300, "DISMISS", "CRITICAL", "probable", "§3.2 / §6 duplicate", [MAL],
    "Duplicate of case 3373: same Sigma rule, same asset, same port. This copy adds the "
    "destination address, which matches the 3371 indicator.",
    flags="duplicate_of:3373 (it is the richer record, so an adjudicator may prefer to keep "
          "this one and dismiss 3373 instead)")

# ---------------- host-lab-01 4444 flows to 185.220.x ------------------------------------------
lab(4290, "ESCALATE", "HIGH", "probable", "§3.3 / §4 corroborated serious event + IOC",
    [MAL, CORR, REACH],
    "Sigma 4444 egress whose destination MISP identifies as a Metasploit handler (case 5215). "
    "Two tools, one a detection, describing an active reverse shell. The host is low-value, but "
    "an interactive foothold inside the network is urgent regardless.")
lab(4291, "MONITOR", "HIGH", "uncertain", "§3.4 / §5 via §9 precedence", [CORR, CRIT, SEV],
    "Corroborated by MISP (case 5213), but that indicator's own event says 'low-confidence "
    "attribution'. Under §9, corroboration shows the flow is real, not that it is malicious.",
    gaps="A higher-confidence source or a sighting for 185.220.101.7.",
    research="185.220.101.7 is a live public Tor relay ('artikel10ber2x', Onionoo 2026-11-28).",
    flags="rubric_tension: read literally, the §4 corroboration bullet (n_tools≥2, one a "
          "detection) would ESCALATE")
lab(4292, "ESCALATE", "HIGH", "probable", "§3.3 / §4 corroborated serious event + IOC",
    [MAL, CORR, REACH],
    "Sigma 4444 egress to an address MISP ties to second-stage payload retrieval (case 5214). "
    "Corroborated, malicious by nature.")
for cid, ip in ((4293, "185.220.116.21"), (4294, "185.220.123.94"), (4295, "185.220.132.133"),
                (4296, "185.220.133.175"), (4297, "185.220.134.194"), (4298, "185.220.138.128"),
                (4299, "185.220.147.155")):
    lab(cid, "MONITOR", "HIGH", "uncertain", "§3.4 / §5 single-tool heuristic", [REACH, CRIT, SEV],
        f"Single Sigma port heuristic to {ip}:4444. No IOC match and no second tool, on a "
        "low-value internal lab workstation.",
        gaps=f"Reputation/sighting for {ip}; the process that opened the socket.",
        flags="context_escalation_possible: the same host beacons to MISP-confirmed C2 in the "
              "same 185.220.0.0/16 (4290, 4292)")
lab(5213, "MONITOR", "HIGH", "uncertain", "§3.4 / §5 via §9 precedence", [CORR, CRIT, SEV],
    "The IOC event itself is titled 'low-confidence attribution'. An unconfirmed indicator on a "
    "low-value lab host, corroborated only as a real flow (Sigma, case 4291). Kept consistent "
    "with 4291.",
    gaps="Indicator confidence, source and last-seen date.",
    research="185.220.101.7 is a live public Tor relay (Onionoo 2026-11-28).",
    flags="rubric_tension: same as 4291")
lab(5214, "ESCALATE", "HIGH", "probable", "§3.3 / §4 IOC + corroboration", [MAL, CORR, REACH],
    "IOC for second-stage payload retrieval, corroborated by the Sigma 4444 detection "
    "(case 4292). Malicious by nature.")
lab(5215, "ESCALATE", "HIGH", "probable", "§3.3 / §4 IOC + corroboration", [MAL, CORR, REACH],
    "IOC for a Metasploit handler on 4444, corroborated by the Sigma detection (case 4290): an "
    "active reverse shell.")

# ---------------- the six constructed missing-evidence cases ----------------------------------
lab(5128, "INSUFFICIENT_EVIDENCE", "MEDIUM", "certain", "§3.1 / §7", [REACH, CRIT],
    "No resolvable asset, so reachability and criticality (ranks 3-4) are unknown and ESCALATE "
    "vs MONITOR cannot be separated. The case is a copy of case 20's CVE with the host removed.",
    gaps="Asset identity; then its exposure, environment and criticality, and the exact package "
         "build (a vendor backport could make it DISMISS, as in case 1).")
lab(5144, "INSUFFICIENT_EVIDENCE", "MEDIUM", "certain", "§3.1 / §7", [MAL],
    "The rule fired with no observable at all: no remote IP, port or process. It cannot be told "
    "apart from a backup job.",
    gaps="Remote IP and port, the process, and the bytes transferred.")
lab(5145, "INSUFFICIENT_EVIDENCE", "HIGH", "certain", "§3.1 / §7", [SEV],
    "No product, version or CVE: CRITICAL is the scanner's bare assertion, and §4 forbids "
    "escalating on severity alone.",
    gaps="Product and version, the matched template, and the request/response that triggered "
         "the match.")
lab(5146, "INSUFFICIENT_EVIDENCE", "MEDIUM", "certain", "§3.1 / §7", [MAL],
    "Something under /etc changed, but not which files or how: routine package upgrade and "
    "persistence look identical in this record.",
    gaps="Changed file list and diffs; dpkg/apt logs at the same time.")
lab(5147, "INSUFFICIENT_EVIDENCE", "MEDIUM", "certain", "§3.1 / §7", [MAL],
    "The indicator has no source or first/last-seen date, so it may be a long-dead sinkholed "
    "address. It does not establish confirmed malicious activity.",
    gaps="Indicator source, confidence and last-seen date; the flow's port and process.")
lab(5148, "INSUFFICIENT_EVIDENCE", "LOW", "certain", "§3.1 / §7", [REACH],
    "Reachability of the vulnerable code is explicitly withheld, which is exactly the "
    "DISMISS-vs-MONITOR question.",
    gaps="Whether the affected code path runs on this host and the package build version. Note "
         "case 24, the same CVE on the same asset, is a false positive at 1.47.0-2.")

# ---------------- write ------------------------------------------------------------------------
cases = list(csv.DictReader(CASES.open(encoding="utf-8")))
ids = [int(c["case_id"]) for c in cases]
missing, extra = set(ids) - set(L), set(L) - set(ids)
assert not missing and not extra, (missing, extra)
for cid, d in L.items():
    if d["disposition"] == "INSUFFICIENT_EVIDENCE":
        assert d["evidence_gaps"], f"rubric §7: IE without gaps on {cid}"

cols = ["case_id", "disposition", "severity", "rationale", "deciding_signals", "evidence_gaps",
        "confidence", "rubric_version", "labelled_at", "labeller", "rule_fired",
        "research_notes", "flags"]
with OUT.open("w", encoding="utf-8", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=cols)
    w.writeheader()
    for cid in ids:
        w.writerow({"case_id": cid, **L[cid], "rubric_version": "rubric-v1",
                    "labelled_at": NOW, "labeller": LABELLER})
print(f"wrote {OUT} ({len(ids)} rows)")
