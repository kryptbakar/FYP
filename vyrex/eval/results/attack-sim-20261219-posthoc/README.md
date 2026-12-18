# Attack simulation, laptop re-run: POST-HOC (2026-12-19)

**This run is post-hoc.** It uses the same frozen plan (`plan.yaml`: the same 29 Atomic Red
Team tests and 16 baseline commands) and the same laptop. Two detection changes were made
**after** seeing the pre-registered run (`../attack-sim-20261218/`), aimed at gaps that run
exposed (commit 427d5f8):

- `rules/vyrex/fim_sudoers.yml`: changes to `/etc/sudoers`, `/etc/sudo.conf` and
  `/etc/sudoers.d/`;
- agent `FIM_SETID_PATHS` (`/tmp`, `/var/tmp`, `/dev/shm`): files that gain setuid or setgid.

The numbers below therefore show what those fixes do on the tests that motivated them. They
are **not** an independent estimate of detection coverage. Quote the pre-registered 6/29
as the measurement, and this run only beside it.

## Result

| | Pre-registered (2026-12-18) | Post-hoc (this run) |
|---|---|---|
| Detected | 6/29 (21%) | **8/29 (28%)** |
| Technique-matched | 6 | 8 |
| Median time to detect | 30.9 s | 29.6 s (max 33.7 s) |
| Baseline findings (16 commands) | 0 | 0 |

- **New:**
  - T1548.001 (setuid on `/tmp/evilBinary`), detected in 3.8 s by File Became SetUID or SetGID
    (HIGH);
  - T1548.003 (`tty_tickets` in `/etc/sudoers`), detected in 19.6 s by Sudoers Configuration
    Changed (MEDIUM).
- **Lost:** none. The six earlier detections are unchanged.
- **The other 21 misses** have the causes in the first run's README. The main one is the
  laptop's poll-mode process collection (`agent.log`: `procmon_mode: poll`). The coverage
  fit (70%) is still not met on the laptop.

## Files

`result.md`, `result.json`, `runlog.json`, `agent.log`, `detector.log` and `environment.md`,
as in the first run. The detector compiled 146 rule files (the first run: 145).
