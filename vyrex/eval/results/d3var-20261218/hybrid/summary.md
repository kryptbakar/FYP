# FR-DET-03: verified rules against equivalent rewrites of their attack

186 rules, 948 requests, Suricata 7 replay. Every testable rule got at least 3 variants.

| status | rules |
|---|---|
| robust | 67 |
| partial | 87 |
| unproven | 9 |
| too-few-variants | 23 |
| untestable | 0 |

| variant | testable rules tried | still fired |
|---|---|---|
| pct-encode | 154 | 140 (90%) |
| dot-segment | 141 | 129 (91%) |
| double-slash | 140 | 130 (92%) |
| param-first | 48 | 40 (83%) |
| param-swap | 23 | 16 (69%) |
| hex-case | 22 | 11 (50%) |
| plus-space | 7 | 0 (0%) |
| chunked | 77 | 77 (100%) |
| form-encode | 28 | 0 (0%) |
| xml-space | 31 | 0 (0%) |
| xml-quote | 10 | 0 (0%) |
| json-space | 8 | 0 (0%) |
| header-case | 19 | 0 (0%) |
| header-ows | 20 | 20 (100%) |

## Unproven rules (fire on no variant)

- sid 9100600 CVE-2015-3035
- sid 9104100 CVE-2020-11738
- sid 9104101 CVE-2020-11738
- sid 9105700 CVE-2020-7796
- sid 9107700 CVE-2022-27593
- sid 9108600 CVE-2023-29298
- sid 9109200 CVE-2023-38950
- sid 9111302 CVE-2025-31125
- sid 9111600 CVE-2025-4632
