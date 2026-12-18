# Attack simulation (NFR-VAL-02, item 49)

`make attack-sim` measures VYREX's host detection against emulated adversary techniques on a
laptop. VYREX did not write either side of the test:
- **Attacks:** Atomic Red Team tests, run verbatim from the vendored atomics (`atomics/`,
  commit a0e3f9b, MIT). Only the input overrides listed in `plan.yaml` change; they point
  internet targets at the lab's attacker host.
- **Rules:** unmodified SigmaHQ Linux rules (`services/intel-enricher/rules/sigmahq`), plus
  VYREX's file-integrity rules for what SigmaHQ covers only through auditd. All rules were
  committed before the first run, in 4774c29.

`plan.yaml` was committed together with the rules, before any run, and results never change
it: it is the pre-registration.

## What runs

```
attacker ──ssh──▶ victim (Debian, real VYREX agent) ──mTLS──▶ sedge ─▶ snats ─▶ sworkers
   │  serves payload / exfil endpoint on :8000                         │            │
   └────────────────────────────────────────────────────────────────────┘   attacksim-v1 index
                                                                                  │
                         sintel: Sigma pass every 20 s over the last 2 h ◀────────┘
                                 -> findings in the vyrex_sim database
```

1. **Baseline.** 16 routine-admin commands over SSH: backups, package simulation, config edits,
   discovery-style commands an operator runs. Every finding here is a false positive.
2. **Quiet gap**, 60 s.
3. **The tests.** 29 tests, one per technique, 45 s apart, each over SSH from the attacker, as
   Atomic Red Team's remote execution does.
4. **Settle**, 120 s, then `score.py`. A test counts as detected if a Sigma finding on the
   victim has its earliest matching event inside the test's window. Time to detect is the
   finding's `first_seen` minus the test start: agent poll, shipping, NATS, workers,
   indexing, then a detection pass.

Everything runs under compose project `vyrexsim`. The run reuses the live stack's database and
search containers, but only through throwaway stores (`vyrex_sim`, `vyrex_sim_ts`,
`attacksim-v1`), which are dropped afterwards. The PKI and the SSH key are generated per run
and deleted.

Knobs:
- `SIM_PROCMON_POLL_S`: default 5, the agent's default.
- `SIM_DETECT_EVERY_S`: default 20.
- `SIM_GAP_S`: default 45.
- `SIM_ONLY=T1053.003,...`: a smoke run on a subset of techniques.
- `KEEP=1`: keep the throwaway stores for inspection.

## Exec-coverage counterfactual (`exec_coverage.py`)

On the laptop the agent cannot see short-lived processes (see the limits below). To tell that
apart from rule coverage, `exec_coverage.py` replays each test and baseline command from a
finished run in a throwaway copy of the victim image (`--network none`) under
`strace -f -e execve,clone...`. It then runs the same frozen `process_creation` rules over
the resulting process events, in a throwaway index:

```
python3 deploy/smoke/attack-sim/exec_coverage.py collect eval/results/attack-sim-<date>/runlog.json eval/results/attack-sim-<date>
docker run --rm --network vyrex_default -v "$PWD:/repo:ro" -v "$PWD/eval/results/attack-sim-<date>:/out" \
  --entrypoint python vyrex-intel-enricher:latest /repo/deploy/smoke/attack-sim/exec_coverage.py score /out
```

The output is `exec-coverage.md`, an estimate of what the lab run's netlink source should
show. It is not a measurement of the agent. Quote it only next to the measured result, never
instead of it.

## Results

- 2026-12-18 laptop dry run: [`eval/results/attack-sim-20261218/`](../../../eval/results/attack-sim-20261218/README.md).
  - Measured: 6/29 detected, median time to detect 30.9 s.
  - Baseline: 0 false positives.
  - Exec-coverage estimate: 20/29.
- 2026-12-19 **post-hoc** re-run, after the sudoers rule and the `/tmp` setuid watch were
  added: [`eval/results/attack-sim-20261219-posthoc/`](../../../eval/results/attack-sim-20261219-posthoc/README.md).
  - 8/29 detected (the same six plus T1548.001 and T1548.003); 0 baseline findings.
  - Not an independent measurement.

## Laptop limits (read before quoting numbers)

- **No real-time process events.** Docker Desktop's kernel is built without
  `CONFIG_PROC_EVENTS`, and the victim container has its own PID namespace, so the agent falls
  back to polling `/proc`. A command that starts and exits between two polls is not seen.
  Most Atomic tests are such commands. On a lab VM the agent uses the kernel's process-event
  connector (agent/README.md, "Process starts"), so the laptop number is a lower bound for
  process-based detection.
- **Not separate machines.** The victim and attacker are containers on one laptop. The
  NFR-VAL-02 fit (two VMs) stays lab work: run the same `plan.yaml` with `attacker/runner.py`
  pointed at the victim VM (`VICTIM=<ip>`, key in `/keys`).
- **Containers.** There is no systemd, so service-stop and service-install tests do their file
  writes but cannot start anything. `chattr` may fail on overlayfs, but the process is still
  started.
