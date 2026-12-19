# Sigma rules evaluated by intel-enricher

`sigma_eval.py` loads every `*.yml` below this folder, recursively. pySigma parses each rule,
`../sigma_pipeline.py` maps it to VYREX telemetry, and `../matcher.py` runs it on every event in
the service's own process (DECISIONS D-074).

| Folder | What | Licence |
|---|---|---|
| `sigmahq/` | Unmodified rules from SigmaHQ commit `5ba74f214919cf937f1f1c37ea0044940913eca0`: `linux/` (process creation, file events, network connections, auditd) and the Linux rules of `threat-hunting/` and `emerging-threats/` | Detection Rule License 1.1 (`sigmahq/LICENSE`); each rule keeps its author field |
| `vyrex/` | File integrity, setuid, YARA and egress rules from before the kernel audit source | project |
| `vyrex/linux/` | Rules written for the kernel audit source and for detection measurement 2. Prefix = purpose: `disc_` discovery, `cred_` credentials, `exec_` execution, `persist_`, `priv_` privilege, `evade_`, `collect_`, `exfil_`, `c2_`, `impact_`, `corr_` correlation | project |
| `tuning.txt` | What this site changes about a published rule: `off`, or another level, with the reason. The rule files themselves are never edited | project |

Some SigmaHQ rules cannot run. Each needs a log the agent does not collect (syslog, web server
logs, DNS names on connections) or raw syscall arguments. `sigma_eval` logs each with its reason,
and `tests/test_sigma_rules.py` keeps the list explicit, so a rule cannot stop working unnoticed.

## Levels

- **LOW**: ordinary administration that an intruder also does (listing users, copying files with
  `scp`). Kept as context. Three different LOW rules from three different programs in one login
  session within five minutes become one MEDIUM finding (`../correlate.py`).
- **MEDIUM and above**: something an analyst should look at. A rule belongs here only if routine
  work rarely triggers it. That is measured on benign commands
  (`deploy/smoke/attack-sim/v2/PREREGISTRATION.md`).
- LOW, informational and correlation rules skip the system's own work: login banners, `dpkg`,
  `apt`, and daemons such as `sshd` and `cron`. MEDIUM and above fire in any context.

## Matching

As the Sigma specification says, text is compared without regard to case unless a rule uses
`|cased`; regular expressions are case-sensitive unless they use `|re|i`. They run on RE2, which
has no look-around or back-references; a rule that needs one is reported as unsupported.

## Updating the SigmaHQ copy

Replace the folders with those of a newer commit, record it above, and run
`bash scripts/test-live.sh intel`. New unsupported rules must be added to the list in the test,
with what they need.
