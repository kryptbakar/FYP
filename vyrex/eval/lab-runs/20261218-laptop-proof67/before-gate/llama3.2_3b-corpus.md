
## Model benchmark — synthesis step

_Measured 2026-12-18 00:41 UTC, http://127.0.0.1:8080, temperature 0._

**Behaviour only — not accuracy.** Accuracy requires ground-truth labels (analyst_feedback is empty); scoring a model against another model's opinion would repeat the circular evaluation documented in METHODOLOGY.md §4.1.

| model | n | schema valid | citations valid | uncited verdicts | abstained | agrees with rubric rules | p50 s | p95 s | deterministic |
|---|---|---|---|---|---|---|---|---|---|
| `llama3.2:3b` | 67 | 67/67 | 67/67 | 0/67 | 0/67 | 34/67 | 10.2 | 17.8 | yes |

### Proof-carrying claims (FR-INV-05)

A claim that names a check is re-run against the structured fields of the records it cites; a false one is removed. *Committed* = a decided verdict whose every surviving claim is proven.

| model | n | claims proven | narrative | rejected: contradicted / unsupported / malformed | committed | verdict withheld (no claim left) |
|---|---|---|---|---|---|---|
| `llama3.2:3b` | 67 | 96 | 4 | 8 / 15 / 73 | 37/67 | 26 |

Rejected claims:

- 1: `asset_critical >=0.8` on F1, A1 - malformed: asset_critical is true/false, not '>=0.8'
- 1: `corroborated 2` on F1, T1 - malformed: corroborated is true/false, not '2'
- 2: `asset_critical >=0.8` on F1, A1 - malformed: asset_critical is true/false, not '>=0.8'
- 2: `corroborated True` on F1, T1 - unsupported: F1, T1 carry no distinct_tools field to check corroborated against
- 3: `asset_critical 0.55` on F1 - malformed: asset_critical is true/false, not '0.55'
- 4: `asset_critical >=0.8` on F1, A1 - malformed: asset_critical is true/false, not '>=0.8'
- 4: `corroborated True` on F1, T1 - unsupported: F1, T1 carry no distinct_tools field to check corroborated against
- 5: `asset_critical >=0.8` on F1, A1 - malformed: asset_critical is true/false, not '>=0.8'
- 5: `corroborated True` on F1, T1 - unsupported: F1, T1 carry no distinct_tools field to check corroborated against
- 6: `asset_critical >=0.8` on F1, A1 - malformed: asset_critical is true/false, not '>=0.8'
- 6: `corroborated 2` on F1, T1 - malformed: corroborated is true/false, not '2'
- 7: `asset_critical 0.55` on A1 - malformed: asset_critical is true/false, not '0.55'
- 8: `asset_critical 0.8` on F1, A1 - malformed: asset_critical is true/false, not '0.8'
- 8: `corroborated True` on F1, T1 - unsupported: F1, T1 carry no distinct_tools field to check corroborated against
- 9: `asset_critical A1` on F1 - malformed: asset_critical is true/false, not 'A1'
- 9: `malicious_technique True` on F1 - contradicted: re-ran malicious_technique(True) on F1: false
- 10: `asset_critical 0.8` on F1, A1 - malformed: asset_critical is true/false, not '0.8'
- 10: `corroborated 2` on T1, H1 - malformed: corroborated is true/false, not '2'
- 11: `asset_critical 0.55` on A1 - malformed: asset_critical is true/false, not '0.55'
- 12: `asset_critical >=0.8` on F1, A1 - malformed: asset_critical is true/false, not '>=0.8'
- 12: `corroborated True` on F1, T1 - unsupported: F1, T1 carry no distinct_tools field to check corroborated against
- 12: `malicious_technique True` on F1, T1 - contradicted: re-ran malicious_technique(True) on F1, T1: false
- 13: `asset_critical >=0.8` on F1, A1 - malformed: asset_critical is true/false, not '>=0.8'
- 13: `corroborated 2` on F1, T1 - malformed: corroborated is true/false, not '2'
- 14: `asset_critical >=0.8` on F1, A1 - malformed: asset_critical is true/false, not '>=0.8'
- 14: `corroborated 2` on F1, T1 - malformed: corroborated is true/false, not '2'
- 14: `asset_critical >=0.8` on F1, A1 - malformed: asset_critical is true/false, not '>=0.8'
- 15: `asset_critical 0.55` on A1 - malformed: asset_critical is true/false, not '0.55'
- 16: `asset_critical >=0.8` on F1, A1 - malformed: asset_critical is true/false, not '>=0.8'
- 16: `corroborated 2` on F1, T1 - malformed: corroborated is true/false, not '2'
- 26: `asset_critical >=0.8` on A1, T1 - malformed: asset_critical is true/false, not '>=0.8'
- 26: `corroborated 2` on A1, T1 - malformed: corroborated is true/false, not '2'
- 27: `asset_critical >=0.8` on A1, T1 - malformed: asset_critical is true/false, not '>=0.8'
- 28: `asset_critical >=0.8` on F1, A1 - malformed: asset_critical is true/false, not '>=0.8'
- 9182: `asset_critical >=0.8` on F1, A1 - malformed: asset_critical is true/false, not '>=0.8'
- 9183: `asset_critical >=0.8` on F1, A1 - malformed: asset_critical is true/false, not '>=0.8'
- 9183: `corroborated True` on F1, T1 - unsupported: F1, T1 carry no distinct_tools field to check corroborated against
- 9184: `asset_critical 0.75` on F1, A1 - malformed: asset_critical is true/false, not '0.75'
- 9184: `asset_critical 0.75` on F1, A1 - malformed: asset_critical is true/false, not '0.75'
- 9184: `cvss_at_least 54.33` on F1, X1 - unsupported: F1, X1 carry no cvss_score field to check cvss_at_least against
- 9184: `asset_critical 0.75` on F1, A1 - malformed: asset_critical is true/false, not '0.75'
- 9185: `asset_critical 0.85` on F1, A1 - malformed: asset_critical is true/false, not '0.85'
- 9185: `cvss_at_least 7.0` on F1, X1 - unsupported: F1, X1 carry no cvss_score field to check cvss_at_least against
- 9186: `asset_critical 0.45` on F1, A1 - malformed: asset_critical is true/false, not '0.45'
- 9186: `corroborated 2` on F1, A1 - malformed: corroborated is true/false, not '2'
- 9187: `asset_critical 0.8` on F1, A1 - malformed: asset_critical is true/false, not '0.8'
- 9189: `asset_critical 0.85` on A1 - malformed: asset_critical is true/false, not '0.85'
- 9197: `asset_critical >=0.8` on F1, A1 - malformed: asset_critical is true/false, not '>=0.8'
- 9197: `corroborated 2` on F1, T1 - malformed: corroborated is true/false, not '2'
- 9201: `asset_critical >=0.8` on F1, A1 - malformed: asset_critical is true/false, not '>=0.8'
- 9202: `asset_critical 0.8` on A1, T1 - malformed: asset_critical is true/false, not '0.8'
- 9202: `corroborated 2` on A1, T1 - malformed: corroborated is true/false, not '2'
- 9203: `asset_critical 0.8` on A1, T1 - malformed: asset_critical is true/false, not '0.8'
- 9203: `corroborated 2` on F1, T1 - malformed: corroborated is true/false, not '2'
- 9204: `asset_critical 0.8` on A1, T1 - malformed: asset_critical is true/false, not '0.8'
- 9204: `corroborated 2` on F1, T1 - malformed: corroborated is true/false, not '2'
- 9205: `asset_critical >=0.8` on F1, A1 - malformed: asset_critical is true/false, not '>=0.8'
- 9206: `asset_critical 0.8` on F1, A1 - malformed: asset_critical is true/false, not '0.8'
- 9207: `asset_critical 0.25` on F1, A1 - malformed: asset_critical is true/false, not '0.25'
- 9208: `corroborated True` on A1, T1 - unsupported: A1, T1 carry no distinct_tools field to check corroborated against

### Per-case dispositions (rubric rules first)

| finding | rubric rules | `llama3.2:3b` |
|---|---|---|
| 1 | MONITOR | ESCALATE |
| 2 | ESCALATE | MONITOR |
| 3 | ESCALATE | MONITOR |
| 4 | ESCALATE | MONITOR |
| 5 | ESCALATE | MONITOR |
| 6 | MONITOR | MONITOR |
| 7 | ESCALATE | MONITOR |
| 8 | MONITOR | MONITOR |
| 9 | MONITOR | MONITOR |
| 10 | MONITOR | MONITOR |
| 11 | MONITOR | MONITOR |
| 12 | MONITOR | MONITOR |
| 13 | MONITOR | MONITOR |
| 14 | MONITOR | MONITOR |
| 15 | MONITOR | MONITOR |
| 16 | MONITOR | MONITOR |
| 26 | MONITOR | MONITOR |
| 27 | MONITOR | MONITOR |
| 28 | MONITOR | MONITOR |
| 9182 | ESCALATE | ESCALATE |
| 9183 | INSUFFICIENT_EVIDENCE | ESCALATE |
| 9184 | ESCALATE | MONITOR |
| 9185 | MONITOR | MONITOR |
| 9186 | INSUFFICIENT_EVIDENCE | MONITOR |
| 9187 | MONITOR | MONITOR |
| 9188 | MONITOR | MONITOR |
| 9189 | MONITOR | MONITOR |
| 9197 | ESCALATE | MONITOR |
| 9201 | ESCALATE | MONITOR |
| 9202 | MONITOR | MONITOR |
| 9203 | MONITOR | MONITOR |
| 9204 | MONITOR | ESCALATE |
| 9205 | ESCALATE | MONITOR |
| 9206 | ESCALATE | ESCALATE |
| 9207 | ESCALATE | MONITOR |
| 9208 | MONITOR | MONITOR |
| 9209 | ESCALATE | MONITOR |
| 9210 | ESCALATE | MONITOR |
| 9211 | ESCALATE | MONITOR |
| 9212 | ESCALATE | MONITOR |
| 9213 | ESCALATE | MONITOR |
| 9214 | ESCALATE | MONITOR |
| 9215 | ESCALATE | MONITOR |
| 9216 | ESCALATE | MONITOR |
| 9217 | ESCALATE | MONITOR |
| 9218 | ESCALATE | MONITOR |
| 9219 | ESCALATE | MONITOR |
| 9220 | ESCALATE | ESCALATE |
| 9221 | ESCALATE | MONITOR |
| 9222 | ESCALATE | MONITOR |
| 9223 | ESCALATE | MONITOR |
| 9256 | MONITOR | MONITOR |
| 9257 | ESCALATE | MONITOR |
| 9258 | ESCALATE | MONITOR |
| 9259 | MONITOR | MONITOR |
| 9260 | MONITOR | MONITOR |
| 9270 | MONITOR | MONITOR |
| 9271 | MONITOR | MONITOR |
| 9272 | MONITOR | MONITOR |
| 9273 | MONITOR | MONITOR |
| 9274 | MONITOR | MONITOR |
| 9275 | MONITOR | MONITOR |
| 9285 | ESCALATE | MONITOR |
| 9286 | ESCALATE | MONITOR |
| 9303 | MONITOR | MONITOR |
| 9304 | MONITOR | DISMISS |
| 9305 | MONITOR | MONITOR |
