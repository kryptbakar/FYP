# Sigma rules evaluated by intel-enricher

`sigma_eval.py` loads every `*.yml` below this folder, recursively. Each rule is compiled with
pySigma through `../sigma_pipeline.py` and run against the telemetry index.

| Folder | What | Licence |
|---|---|---|
| `sigmahq/linux/{process_creation,file_event,network_connection}` | Unmodified rules from SigmaHQ release **r2026-07-01**: 135 rules. The tarball's SHA-256 is `c9be92eecb216941f681504eb5cf917598377bee665b344a0456e90093f8023d` | Detection Rule License 1.1 (`sigmahq/LICENSE`); each rule keeps its author field |
| `vyrex/` | VYREX's own rules (`product: vyrex`) for what SigmaHQ covers only through auditd: file-integrity persistence, setuid, YARA. They also hold the original egress rule. Written before the item 49 attack simulation, without looking at its results, except `fim_sudoers.yml`, which was added afterwards (item 51) for the gap that run exposed | project |

Of the 135 SigmaHQ rules, 8 do not compile. Each needs a field the agent does not collect, such
as the process that wrote a file or opened a connection. `sigma_eval` logs each one as
unsupported, with its reason. The test suite (`tests/test_sigma_rules.py`) keeps that list
explicit.

To update the SigmaHQ copy, replace the three folders with those from a newer release tag.
Record the tag and the tarball's SHA-256 here, then run `bash scripts/test-live.sh intel`.
SigmaHQ's `auditd`, `builtin` and `ESXi` rules are not copied: no VYREX collector produces
those log sources.

Matching is case-sensitive. Telemetry fields are exact keywords, and Linux paths are
case-sensitive anyway. Sigma's default is case-insensitive, so a rule that relies on mixed-case
command lines can miss.
