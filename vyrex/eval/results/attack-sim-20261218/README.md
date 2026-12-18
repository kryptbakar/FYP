# Attack simulation, laptop dry run (2026-12-18)

NFR-VAL-02 dry run with `make attack-sim` (harness: `deploy/smoke/attack-sim/`). The plan,
the rules and the agent configuration were fixed before this run (`plan.yaml`, commit
4774c29). Nothing was tuned after seeing these results.

**Verdict.** On the laptop the run fails the coverage criterion (6/29 detected; the fit is
70%). It passes the time-to-detect criterion (median 30.9 s; the fit is 300 s). The
two-VM lab run that NFR-VAL-02 names is still to do.

## Files

| File | What it is |
|---|---|
| `result.md`, `result.json` | Measured end to end: victim agent → edge → workers → OpenSearch → detector → findings |
| `runlog.json` | Runner log: each Atomic test's command, start time (t0) and exit code; the baseline commands |
| `agent.log`, `detector.log`, `environment.md` | Agent start-up (procmon mode), detector passes, versions and timings |
| `exec-coverage.md`, `exec-coverage.json` | Counterfactual: the same frozen rules on a complete exec record (see below) |
| `exec-traces/*.gz` | `strace -f` record of each test (`tNN`) and baseline command (`bNN`), the input to the counterfactual |

## Measured

- **6/29 (21%) detected**, and all 6 carried the test's own ATT&CK technique.
- All 6 came from VYREX file-integrity rules: cron.d, systemd unit, .bashrc, account
  database, rc.local, PAM.
- Time to detect: median **30.9 s**, max 34.5 s. Most of it is the FIM scan interval plus the
  20 s detection pass.
- **Baseline: 16 routine-admin commands → 0 findings.**

## Why 23 were missed

| Cause | Tests | Kind |
|---|---|---|
| **No process starts seen.** Docker Desktop's kernel has no process-event connector, and the victim runs in its own PID namespace, so the agent polls `/proc` every 5 s (`agent.log`: `procmon_mode: poll`). Atomic commands finish in milliseconds. The only process events in the whole run (44) came from the 60 s port-scan loop. | most of the 23 | laptop limit |
| `/tmp` is not in the FIM watch list, so the setuid binary in `/tmp/evilBinary` was not seen | T1548.001 | coverage gap |
| `/etc/sudoers` changed (fim_event arrived) but no rule covers it. The SigmaHQ file rule only covers `/etc/sudoers.d/`, and its dpkg filter needs `Image`, so it is one of the 8 rules reported unsupported. | T1548.003 | rule gap |
| The atomic rewrites `authorized_keys` with its own contents, so the content hash does not change | T1098.004 | by design (FIM compares content, mode and owner) |
| Download, user-agent and exfil tests went over plain HTTP to a private address on port 8000. No network rule flags that: the VYREX egress rule matches only port 4444, and the SigmaHQ Linux network rules target specific tools and hostnames. | T1105, T1071.001, T1048.002 | rule scope |

## Counterfactual: complete process telemetry (`exec-coverage.md`)

To separate the laptop limit from the rules, each test and baseline command was replayed in a
throwaway copy of the victim image (`--network none`, the attacker's address replaced by
localhost) under `strace -f -e execve,clone…`. That records every program start with its
argv, parent and executable, which is what the agent's netlink source reports on a lab VM.
The trace became `process_event` documents in a throwaway index. The **same frozen**
`process_creation` rules ran over them. No rule or agent setting changed.

- Process rules on the exec record: 15/29.
- Measured **or** process rules: **20/29 (69%)**, one test short of the 70% fit. 14 of the 20
  carried the test's own technique or its parent.
- Baseline under the same tracing: **5 of 16 routine commands flagged**, all LOW or INFO
  (System Information Discovery, Curl Usage, Crontab Enumeration, Local Accounts Discovery,
  File and Directory Discovery). None was at medium or above.

What this shows, and what it does not:

- The collection gap explains most of the laptop number. With real exec events, the same rules
  roughly triple coverage.
- The broad SigmaHQ discovery rules that catch T1082, T1087 and T1033 also fire on routine
  admin. Complete process telemetry gives a 5/16 false-positive rate at LOW/INFO. VYREX should
  therefore triage LOW/INFO Sigma hits rather than page on them, and the lab run should report
  severity-filtered figures alongside the raw ones.
- This is **not** a measurement of the agent. strace sees every exec; the netlink connector
  can drop events under load (the agent counts them in `procmon_dropped`). Network-dependent
  steps ran without a network. The 20/29 is an estimate of what the lab run should show, not
  a result.

## Follow-ups (for a separately labelled re-run, not this one)

1. Run the same plan on the two-VM lab (netlink procmon). That is the NFR-VAL-02 measurement.
2. A VYREX FIM rule for `/etc/sudoers` and `/etc/sudoers.d/*` changes (no `Image` needed). **Done** (427d5f8); see the post-hoc re-run `../attack-sim-20261219-posthoc/`.
3. Consider adding `/tmp`, `/var/tmp` and `/dev/shm` to FIM with the setuid/setgid check
   only (mode changes, no hashing), to keep the cost low. **Done** (427d5f8, `FIM_SETID_PATHS`).
4. Report LOW/INFO Sigma hits as a separate tier in the score.

## Disclosures

- The runner crashed on one benign entry during the smoke run: YAML read
  `python3 -c "…{'ok': True}…"` as a mapping. The entry was quoted in `plan.yaml`. The
  command it runs is byte-for-byte the same, and the runner now rejects non-string entries.
- `strace` was added to the victim image for the counterfactual only. The agent never uses it.
- Exit codes: T1543.002 returned 127 (no `systemctl` in a container), but its unit-file write
  happened and was detected. T1552.003 and T1046 returned 1 (grep found nothing; the scan hit
  closed ports). Both still started their processes.
