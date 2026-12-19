# FR-DET-03: robustness verdict per offered rule

Rules: `eval/results/d2-20261220/verified.rules`. Verdicts: `eval/results/d3var-20261220/report.json`. Each rule below carries `metadata: vyrex_robustness <verdict>` in `verified.rules` here.

A rule needs >= 3 applicable rewrites to be judged; one that fires on none of them is `unproven`. Rules stay offered (D-070); the marker tells the approver.

| verdict | rules |
|---|---|
| robust | 152 |
| partial | 34 |
| unproven | 0 |
| too-few-variants | 0 |
| untestable | 0 |
| untested | 0 |

## Re-judged against these rules' own literals

The report's requests were built from `eval/results/d2-20261218/verified.rules`. Rewrites that leave the stamped rule's literals intact were dropped; 0 verdict(s) changed:

