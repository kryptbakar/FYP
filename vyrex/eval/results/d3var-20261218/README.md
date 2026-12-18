# FR-DET-03 rule robustness: equivalent rewrites (2026-12-18)

`raw/` is the rule set as shipped (`http.uri.raw`, whole literals); `hybrid/` is the recompiled
set. Each has the generated `summary.md` and `report.json`. Analysis: `docs/NUCLEI2SURICATA.md`.

## Reading `summary.md`

"Every testable rule got at least 3 variants" is true only for testable rules. Of the 186 rules
offered, 23 are `too-few-variants` in both runs: fewer than 3 rewrites apply to them, so they
are not judged robust or unproven. The statuses cover all 186:

| status | raw | hybrid |
|---|---:|---:|
| robust | 0 | 67 |
| partial | 83 | 87 |
| unproven | 80 | 9 |
| too-few-variants | 23 | 23 |

The hybrid column is the report as measured. Five of its verdicts do not hold for the rules they
describe: the requests were built from the d2-20261202 rules, and for sids 9105200, 9105800,
9112800, 9117900 (robust) and 9117000 (partial) some counted rewrites leave the recompiled rule's
own literals intact. Re-judged against the d2-20261218 rules they are too-few-variants: 63 robust,
86 partial, 9 unproven, 28 too-few-variants (`eval/results/d2rob-20261219/`, `robustness.py
annotate --plan-rules`).

The 9 `unproven` hybrid rules (sids 9100600, 9104100, 9104101, 9105700, 9107700, 9108600,
9109200, 9111302, 9111600) are in `../d2-20261218/verified.rules` with no marker that says so
(for example sid 9100600, line 16).
