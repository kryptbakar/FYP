# FR-DET-03: verified rules against equivalent rewrites of their attack

186 rules, 1295 requests, Suricata 7 replay. Every testable rule got at least 3 variants.

| status | rules |
|---|---|
| robust | 75 |
| partial | 101 |
| unproven | 10 |
| too-few-variants | 0 |
| untestable | 0 |

| variant | testable rules tried | still fired |
|---|---|---|
| pct-encode | 174 | 163 (93%) |
| dot-segment | 133 | 117 (87%) |
| double-slash | 132 | 117 (88%) |
| param-first | 8 | 0 (0%) |
| param-swap | 6 | 0 (0%) |
| hex-case | 13 | 1 (7%) |
| plus-space | 9 | 0 (0%) |
| chunked | 81 | 81 (100%) |
| form-encode | 26 | 0 (0%) |
| form-param-swap | 18 | 0 (0%) |
| xml-space | 33 | 0 (0%) |
| xml-quote | 12 | 0 (0%) |
| json-space | 9 | 0 (0%) |
| header-case | 20 | 0 (0%) |
| header-ows | 21 | 21 (100%) |
| pct-all | 174 | 163 (93%) |
| pct-lower | 169 | 158 (93%) |
| path-param | 12 | 0 (0%) |
| win-case | 8 | 0 (0%) |
| form-all | 26 | 0 (0%) |
| header-tab | 21 | 21 (100%) |
| mp-boundary | 2 | 0 (0%) |
| mp-case | 2 | 0 (0%) |

## Unproven rules (fire on no variant)

- sid 9100600 CVE-2015-3035
- sid 9102600 CVE-2019-20085
- sid 9104100 CVE-2020-11738
- sid 9104101 CVE-2020-11738
- sid 9105700 CVE-2020-7796
- sid 9107700 CVE-2022-27593
- sid 9108600 CVE-2023-29298
- sid 9109200 CVE-2023-38950
- sid 9111302 CVE-2025-31125
- sid 9111600 CVE-2025-4632

## Too few variants (fewer than 3 rewrites apply: not judged)


## Untestable rules (rebuilt baseline did not fire)

