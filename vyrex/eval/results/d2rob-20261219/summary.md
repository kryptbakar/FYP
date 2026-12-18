# FR-DET-03: robustness verdict per offered rule

Rules: `eval/results/d2-20261218/verified.rules`. Verdicts: `eval/results/d3var-20261218/hybrid/report.json`. Each rule below carries `metadata: vyrex_robustness <verdict>` in `verified.rules` here.

A rule needs >= 3 applicable rewrites to be judged; one that fires on none of them is `unproven`. Rules stay offered (D-070); the marker tells the approver.

| verdict | rules |
|---|---|
| robust | 63 |
| partial | 86 |
| unproven | 9 |
| too-few-variants | 28 |
| untestable | 0 |
| untested | 0 |

## Unproven: fired on none of its rewrites

- sid 9100600: 0/3 fired (dot-segment, double-slash, pct-encode)
- sid 9104100: 0/6 fired (dot-segment, double-slash, hex-case, param-first, param-swap, pct-encode)
- sid 9104101: 0/6 fired (dot-segment, double-slash, hex-case, param-first, param-swap, pct-encode)
- sid 9105700: 0/4 fired (dot-segment, double-slash, param-first, pct-encode)
- sid 9107700: 0/5 fired (dot-segment, double-slash, param-first, param-swap, pct-encode)
- sid 9108600: 0/4 fired (dot-segment, param-first, param-swap, pct-encode)
- sid 9109200: 0/4 fired (dot-segment, double-slash, param-first, pct-encode)
- sid 9111302: 0/5 fired (dot-segment, double-slash, param-first, param-swap, pct-encode)
- sid 9111600: 0/5 fired (dot-segment, double-slash, param-first, param-swap, pct-encode)

## Too few variants: fewer than 3 rewrites apply

- sid 9100200: 1/1 fired (pct-encode)
- sid 9100201: 1/1 fired (pct-encode)
- sid 9100400: 2/2 fired (hex-case, pct-encode)
- sid 9100401: 2/2 fired (hex-case, pct-encode)
- sid 9100402: 2/2 fired (hex-case, pct-encode)
- sid 9100500: 1/1 fired (pct-encode)
- sid 9101400: 1/1 fired (pct-encode)
- sid 9101700: 2/2 fired (chunked, pct-encode)
- sid 9102600: 0/2 fired (hex-case, pct-encode)
- sid 9105200: 1/1 fired (pct-encode)
- sid 9105500: 1/2 fired (chunked, form-encode)
- sid 9105800: 1/1 fired (pct-encode)
- sid 9105900: 1/2 fired (chunked, form-encode)
- sid 9106800: 1/1 fired (pct-encode)
- sid 9107000: 2/2 fired (chunked, pct-encode)
- sid 9107200: 1/2 fired (header-case, header-ows)
- sid 9107301: 1/1 fired (pct-encode)
- sid 9108300: 1/1 fired (pct-encode)
- sid 9110500: 1/1 fired (pct-encode)
- sid 9110600: 1/1 fired (pct-encode)
- sid 9112501: 1/1 fired (pct-encode)
- sid 9112800: 1/1 fired (pct-encode)
- sid 9114000: 1/1 fired (pct-encode)
- sid 9114100: 1/1 fired (pct-encode)
- sid 9116200: 1/1 fired (pct-encode)
- sid 9116500: 1/1 fired (pct-encode)
- sid 9117000: 1/2 fired (chunked, form-encode)
- sid 9117900: 1/1 fired (pct-encode)

## Re-judged against these rules' own literals

The report's requests were built from `eval/results/d2-20261202/verified.rules`. Rewrites that leave the stamped rule's literals intact were dropped; 5 verdict(s) changed:

- sid 9105200: robust -> too-few-variants
- sid 9105800: robust -> too-few-variants
- sid 9112800: robust -> too-few-variants
- sid 9117000: partial -> too-few-variants
- sid 9117900: robust -> too-few-variants
