# Confirmation run: pre-registration (20 December 2026)

Written and committed before either new set was run. The first sealed result
([`eval/results/detection-v2-20261220`](../../../../eval/results/detection-v2-20261220/README.md)) stays as it
is: 40 of 45 detected (88.9%), and criterion 4 not met, with 3.3% false alarms against a limit of 2%.

## Why

Nine of the 14 false alarms came from rules that were too broad. They have been narrowed (v2.1), and the
commands that showed it are now spent: a better number on them would prove nothing. The same is true of
the `holdout` and `caldera` attacks. So v2.1 is judged on two sets that nobody here has looked at.

| Set | Size | Source | Selection |
|---|---|---|---|
| `benign-fresh` | 800 commands | NL2Bash, the 400 after those already used, from each half in hash order | `select_benign.py ... fresh`, hash in `benign-fresh.sha256` |
| `rta` | 85 scripts, 40 techniques | Elastic Red Team Automation (`elastic/cortado`), a third author | every Linux script that does not need the bundled x86-64 helper program (93 do), `select_rta.py`, hash in `rta.sha256` |

Only counts were looked at: how many scripts there are, and how many need the helper. Their names and
code were not read. They run by number, so that a rule cannot match a script's name on a command line.

## What changed since the freeze of v2

Rules only: eight narrowed, one SigmaHQ rule set to LOW in `tuning.txt`, two LOW rules added (reading
`known_hosts`, checking internet reachability). The agent, the matcher and the correlation are the same.
The runner gained `--empty-script` and `--strict-exit`.

## Definitions

As in [PREREGISTRATION.md](PREREGISTRATION.md), with these additions for `rta`:
- A script is *invalid* if it ends with a non-zero exit code: the launcher then ended in a Python error,
  because a file, a program or a Python version was missing. A script stopped at the 60 s limit is
  valid. The rate over all attempted scripts is
  reported beside the rate over valid ones.
- An empty window runs the same launcher and does nothing (`launch.py 0`).

## Criteria

1. At most 2% of valid `benign-fresh` commands raise MEDIUM or above. This is criterion 4 again.
2. At least 70% of valid `rta` scripts detected at any severity.
3. Median time to detect at most 5 minutes.

Both sets run once, after the commit whose message starts with `FREEZE detection v2.1`, whatever the
result. `holdout`, `caldera` and `benign-holdout` are scored again with the v2.1 rules from the recorded
telemetry, to show whether narrowing the rules cost any detection, and are labelled post-hoc.

## Known limits

Elastic wrote these scripts to set off its own detection rules. Many imitate a behaviour by starting a
renamed program with suspicious arguments rather than by doing it, and SigmaHQ's authors know the same
behaviours.
