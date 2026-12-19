# FR-DET-03: verified rules against equivalent rewrites of their attack

186 rules, 1270 requests, Suricata 7 replay. Every testable rule got at least 3 variants.

| status | rules |
|---|---|
| robust | 152 |
| partial | 34 |
| unproven | 0 |
| too-few-variants | 0 |
| untestable | 0 |

| variant | testable rules tried | still fired |
|---|---|---|
| pct-encode | 174 | 174 (100%) |
| dot-segment | 133 | 117 (87%) |
| double-slash | 132 | 117 (88%) |
| param-first | 8 | 0 (0%) |
| param-swap | 6 | 0 (0%) |
| hex-case | 13 | 13 (100%) |
| plus-space | 9 | 3 (33%) |
| chunked | 78 | 78 (100%) |
| form-encode | 26 | 26 (100%) |
| form-param-swap | 8 | 8 (100%) |
| xml-space | 33 | 33 (100%) |
| xml-quote | 12 | 0 (0%) |
| json-space | 9 | 9 (100%) |
| header-case | 20 | 20 (100%) |
| header-ows | 21 | 21 (100%) |
| pct-all | 174 | 174 (100%) |
| pct-lower | 169 | 169 (100%) |
| path-param | 2 | 0 (0%) |
| win-case | 8 | 7 (87%) |
| form-all | 26 | 26 (100%) |
| header-tab | 21 | 21 (100%) |
| mp-boundary | 0 | 0 (0%) |
| mp-case | 2 | 2 (100%) |

## Unproven rules (fire on no variant)


## Too few variants (fewer than 3 rewrites apply: not judged)


## Untestable rules (rebuilt baseline did not fire)

