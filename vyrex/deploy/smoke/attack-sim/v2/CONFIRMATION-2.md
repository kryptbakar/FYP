# Second confirmation run: pre-registration (20 December 2026)

Written and committed before either new set was run. The earlier sealed results stay as they are:
[v2](../../../../eval/results/detection-v2-20261220/README.md) (Atomic Red Team 88.9%, false alarms 3.3%,
limit missed) and [v2.1](../../../../eval/results/detection-v2.1-20261220/README.md) (false alarms 1.3%,
Elastic's scripts 47.5%, criterion missed).

## Why

26 of the 31 misses in v2.1 forge packets through raw sockets, which the agent did not report. Now it
does (v2.2). The 85 scripts that showed the gap are spent, so v2.2 is judged on two sets nobody here has
looked at.

| Set | Size | Selection |
|---|---|---|
| `rta-helper` | 93 scripts, 38 techniques, Elastic Red Team Automation | the Linux scripts that `rta` left out because they start a bundled x86-64 helper; `select_rta.py ... helper`, hash in `rta-helper.sha256` |
| `benign-fresh-2` | 800 NL2Bash commands | the next 400 of each half in hash order; `select_benign.py ... fresh-2`, hash in `benign-fresh-2.sha256` |

The scripts run with a native stand-in for the helper, [`vm/rta_helper.c`](vm/rta_helper.c). It was
written from the helper's own behaviour and compared with the original in an emulated container: the same
output, exit codes and child programs, apart from the wording of two error messages.

What was looked at: how many scripts use which helper file. Their names and code were not read.

## What changed since v2.1

- **Agent:** reports raw and packet sockets (`raw_socket`) and eBPF program loads (`bpf_load`).
- **Rules:** five added (raw socket by a script or unpackaged program, raw socket by another program, eBPF
  load, `/etc/hosts` changed, file-sharing or remote-desktop port on the internet). One narrowed: a user
  called `john` is not John the Ripper.
- The matcher and the correlation are the same.

On the 85 spent scripts, run again with the stand-in: 80 of 84. This is a development number.

## Definitions

As in [PREREGISTRATION.md](PREREGISTRATION.md), except for the validity of a script. The rule of the
first confirmation run (any error makes it invalid) threw out scripts that had acted and then met a
refused connection. Now a script is invalid only if it failed because something was missing or could not
be run, recognised by this expression in its output:

`FileNotFoundError|ModuleNotFoundError|ImportError|PermissionError|Exec format error|exit status 12[67]|CalledProcessError\(12[67]`

This makes more scripts count, detected or not. The rate over all attempted scripts is reported beside it.

## Criteria

1. At least 70% of valid `rta-helper` scripts detected at any severity.
2. At most 2% of valid `benign-fresh-2` commands raise MEDIUM or above.
3. Median time to detect at most 5 minutes.

Both sets run once, after the commit whose message starts with `FREEZE detection v2.2`, whatever the
result.

## Known limits

- The author is the same as in the first confirmation run, so this set is not a fourth opinion.
- These scripts mostly start a copy of a small program under another program's name, with suspicious
  arguments. That tests rules on program starts. It says little about attacks that stay inside one process.
