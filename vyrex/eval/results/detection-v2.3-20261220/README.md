# Third confirmation run: false alarms of detection v2.3 (20 December 2026)

Plan and criterion: [CONFIRMATION-3.md](../../../deploy/smoke/attack-sim/v2/CONFIRMATION-3.md). Frozen state:
commit `85e652c`. The 1,600 commands were unread until this run.

| Criterion (fixed in advance) | Result | Met |
|---|---|---|
| At most 2% of valid `benign-fresh-3` commands raise MEDIUM or above | **37 of 1,532 = 2.4%** (95% CI 1.8 to 3.3) | **no** |

Any severity: 485 of 1,532 (31.7%).

The plan called this the last run of its kind, and it was. All four sealed runs together:

| Run | Rules | MEDIUM or above |
|---|---|---|
| `benign-holdout` | v2 | 14 of 427 (3.3%) |
| `benign-fresh` | v2.1 | 10 of 767 (1.3%) |
| `benign-fresh-2` | v2.2 | 16 of 777 (2.06%) |
| `benign-fresh-3` | v2.3 | 37 of 1,532 (2.4%) |

The last one is the figure to quote: it has the final rules and the most commands. **VYREX raises a false
alarm on about one in 40 administrator one-liners, and the 2% limit is not met.**

What the figure is not: a number of alarms per day. NL2Bash holds commands that people had to ask about,
such as `find / ... -exec`, and the victim ran them all as root. Nobody has measured an ordinary
working day yet.

## What raised them

- About 12 come from file names. `find ... | xargs grep` puts hundreds of names on one command line, and a name
  such as `selinux` or `qemu` was read as the program of that name.
- Five are groups of three weak signals, four are files moved into `/tmp`, four are wide permissions.
- `cat` or `grep` over everything in `/etc`, as root, does read `/etc/shadow` (2).
- One is a plain mistake: "seamstress" contains "stress ", the name of a load generator.
- The rest are single cases: setuid searches, a mailbox opened, `shred`, a browser cache deleted.

Afterwards (v2.4) the rules that look for a product's name were told to ignore commands started by `find` and
`xargs`, and "stress" must be a word of its own. On the same recorded commands that gives 30 of 1,532
(1.96%), and no attack of any recorded set is lost. These commands were known by then, so this is a
development number, not a result.

## Deviations

One command took the second victim down; the runner restarted it and went on. The VM login name in the
evidence was replaced by `labuser`.

## Files

`result.md`, `result.json`, `runlog-benign-fresh-3a.json` and `-3b.json` (one per victim), `trace.jsonl.gz`,
`findings.json`, `telemetry-counts.txt`, `detector.txt`.
