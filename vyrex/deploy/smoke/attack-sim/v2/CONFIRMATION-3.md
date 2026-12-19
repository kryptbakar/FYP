# Third confirmation run, false alarms only: pre-registration (20 December 2026)

Written and committed before the set was run. The [second run](../../../../eval/results/detection-v2.2-20261220/README.md)
detected 91 of 92 unread attack scripts but missed the false-alarm limit by one command: 16 of 777
(2.06%) against 2%. That result stays.

## What changed since v2.2

Rules only, and only to raise fewer alarms:
- reading `/proc/<pid>/maps` is LOW; reading `mem` stays HIGH;
- `tar --checkpoint-action` needs `exec`;
- a symbolic link counts as renaming a system program only if it points to a shell;
- SigmaHQ's binary-padding rule is LOW: it matches every `truncate -s`.

Scored again on the recorded telemetry, no attack of any earlier set is lost.

## Set and criterion

`benign-fresh-3`: the next 800 NL2Bash commands of each half in hash order, 1,600 in all, twice as many as
before because the limit is close (`select_benign.py ... fresh-3`, hash in `benign-fresh-3.sha256`). Two
fresh victims share it: commands 1 to 800 and 801 to 1,600. If a command takes a victim down, the rest runs on
another one.

At most 2% of valid commands raise MEDIUM or above.

**This is the last run of this kind, whatever the result.** Narrowing rules and drawing a new set until one
passes would prove nothing, so the report gives every run: 3.3%, 1.3%, 2.06% and this one.
