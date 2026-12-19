# Detection measurement 2 (20 December 2026)

Plan, sets and definitions: [PREREGISTRATION.md](../../../deploy/smoke/attack-sim/v2/PREREGISTRATION.md).
Frozen state: commit `cc8f0bf` ([FREEZE.md](../../../deploy/smoke/attack-sim/v2/FREEZE.md)). Every sealed
set was run once, after that commit.

## Result

| Criterion (fixed in advance) | Result | Met |
|---|---|---|
| 1. At least 20 techniques, from a second machine against a VM | 25 techniques with a valid test | yes |
| 2. At least 70% of valid `holdout` tests detected, any severity | **40 of 45 = 88.9%** (95% CI 76.5 to 95.2) | yes |
| 3. Median time to detect at most 5 minutes | **8.7 s** (longest 13.4 s) | yes |
| 4. At most 2% of `benign-holdout` commands raise MEDIUM or above | **14 of 427 = 3.3%** (95% CI 2.0 to 5.4) | **no** |

Beside the headline:

| Set | Delivery | Any severity | MEDIUM or above | Techniques | Empty windows |
|---|---|---|---|---|---|
| `holdout` | standard input (headline) | 40/45 = 88.9% | 26/45 = 57.8% | 23/25 | 0/16 |
| `holdout` | `sh -c` | 42/45 = 93.3% | 30/45 = 66.7% | 23/25 | 0/16 |
| `caldera` | standard input | 22/29 = 75.9% | 8/29 = 27.6% | 19/23 | 1/7 |
| `caldera` | `sh -c` | 22/29 = 75.9% | 9/29 = 31.0% | 19/23 | 1/7 |
| `caldera`, technique families absent from `dev` | standard input | 8/12 | 2/12 | 7/10 | |

Of all 75 attempted `holdout` tests, 61 (81.3%) raised a finding. 142 of 427 benign commands (33.3%)
raised a finding of any severity; LOW is context, not a request to look.

Every test, every miss and every rule that fired: [result.md](result.md), `result.json`.

## What was missed

`holdout` (5):
- Three did not do anything on this victim: `sockstat` is not installed, the domain-generation script
  needs `dig`, and the Microsoft tunnel binary is for another processor. They end with an exit code that
  the rules fixed in advance call valid, so they count as misses.
- One `ping` of a public address, and `find` over the user's own home. Both are daily use.

`caldera` (7): `ls`, `pwd`, `date`, `which go`, `mkdir staged`, a sentence written to a text file, and
`cat ~/.ssh/known_hosts`. Six cannot be told from daily use by the command alone; the last one is a real gap.

## What raised the false alarms

Five of the 14 are events an analyst would want to see: a new account, passwordless sudo, a hand-written
service, a search for setuid programs, and a `find ... -exec rm` whose variable was empty, so that it
deleted the system. The other nine are rules that are too broad: an archive of a web folder, `.ssh`
created for a new user, `apache2` being installed, a mail folder being sorted.

## Invalid tests

30 of 75 `holdout` tests could not run on this victim: FreeBSD and Red Hat variants, tests that need a
desktop, and tools that failed to install or compile. The runner decided this from prerequisites and
exit codes, before scoring.

## Deviations

- The command `find $backup_path/* -mtime +30 -exec rm {} \;` from the benign corpus deleted the victim's
  system, and the runner stopped when the VM did not come back. Its 239 results were kept. The
  remaining 211 commands ran on a fresh victim. No command ran twice.
- The VM login name in the evidence was replaced by `labuser`.

## Files

`runlog-*.json` (commands, times, exit codes), `trace.jsonl.gz` (each matched event and when its finding
was stored), `findings.json` (the findings table at the end), `telemetry-counts.txt`, `detector.txt`.
Victim: Debian 12.15, Linux 6.1.0-59 arm64, 1 GB, as a VM. Attacker: the host computer, over SSH.
