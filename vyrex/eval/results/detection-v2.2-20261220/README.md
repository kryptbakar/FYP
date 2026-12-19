# Second confirmation run, detection v2.2 (20 December 2026)

Plan and criteria: [CONFIRMATION-2.md](../../../deploy/smoke/attack-sim/v2/CONFIRMATION-2.md). Frozen state:
commit `b72f5a9`. Both sets were unread until this run.

## Result

| Criterion (fixed in advance) | Result | Met |
|---|---|---|
| 1. At least 70% of valid `rta-helper` scripts detected, any severity | **91 of 92 = 98.9%** (95% CI 94.1 to 99.8) | yes |
| 2. At most 2% of `benign-fresh-2` commands raise MEDIUM or above | **16 of 777 = 2.06%** (95% CI 1.3 to 3.3) | **no**, by one command |
| 3. Median time to detect at most 5 minutes | **7.9 s** (longest 13.2 s) | yes |

All 91 are at MEDIUM or above, and all 38 techniques were detected. Of the 93 attempted scripts, 91
(97.8%). Empty windows: 0 of 19. Benign commands that raised a finding of any severity: 237 of 777 (30.5%).

## How much 98.9% means

92 of the 93 scripts start a program from `/tmp` or `/dev/shm`, and VYREX has rules for that place alone.
An intruder who works from another folder does not give that away. Scored without every rule about where a
program lies or which shell started it:

| | Detected |
|---|---|
| any severity | 78 of 92 (84.8%) |
| MEDIUM or above | 69 of 92 (75.0%) |

This second table was worked out after the run. The scripts also come from the same author as the first
confirmation run, where 47.5% were detected.

The one miss, script 87, copies a file and deletes it again without starting anything. Script 83 was
invalid: a folder it writes to does not exist.

## False alarms (16)

- Five are searches for setuid, setgid or world-writable files. The commands are the same when an
  intruder runs them.
- One renamed the whole of `/etc`, by a mistake in the published command. Its CRITICAL finding is right,
  but the command is in the benign set and counts.
- Five come from rules that are too broad: `/proc/<pid>/maps` taken for a memory dump (2), `truncate` used to
  shorten a file, `tar --checkpoint-action=dot`, and a symbolic link to `perl`.
- The others: `wp-config.php` searched, `chmod 666`, a proxy given by address, a token sent with `curl`,
  the host name set, and a shell started through `env`.

## Deviations

Both runs stopped before the end, for reasons outside the detector. They were continued from the next
test on fresh victims, with the same container images and agent binary.

- **`rta-helper`** stopped after 55 scripts, at the first script that ended in an error, because of a fault
  in the runner's new validity check. The fault was corrected and tested on made-up commands. Script 56 had
  run without being recorded, so it ran again; no other script ran twice. The score at the stop was 55 of
  55, and is not quoted as a result.
- **`benign-fresh-2`** stopped after 707 commands: `find /etc -print0 -name "*.txt" | xargs -0 ... mv` had
  renamed `/etc`, and the victim did not come back. The remaining 93 ran on a second victim.
- The VM login name in the evidence was replaced by `labuser`.

## Files

`result.md`, `result.json`, `runlog-*.json` (a second file per set for the continued part),
`trace.jsonl.gz`, `findings.json`, `telemetry-counts.txt`, `detector.txt`. The evidence of both parts is
merged; victims `r3` and `f2` belong to the first part, `r4` and `f3` to the second. Agent binary (linux/arm64):
SHA-256 `22b2dd3ab77928259b947072d7b8d29f4cb3237a651020e4d56dce01ecb9e216`.
