
## Model benchmark — synthesis step

_Measured 2026-12-17 23:09 UTC, http://127.0.0.1:8080, temperature 0._

**Behaviour only — not accuracy.** Accuracy requires ground-truth labels (analyst_feedback is empty); scoring a model against another model's opinion would repeat the circular evaluation documented in METHODOLOGY.md §4.1.

| model | n | schema valid | citations valid | uncited verdicts | abstained | agrees with rubric rules | p50 s | p95 s | deterministic |
|---|---|---|---|---|---|---|---|---|---|
| `qwen2.5:3b` | 67 | 67/67 | 67/67 | 0/67 | 0/67 | 34/67 | 20.7 | 227.3 | yes |

### Proof-carrying claims (FR-INV-05)

A claim that names a check is re-run against the structured fields of the records it cites; a false one is removed. *Committed* = a decided verdict whose every surviving claim is proven.

| model | n | claims proven | narrative | rejected: contradicted / unsupported / malformed | committed | verdict withheld (no claim left) |
|---|---|---|---|---|---|---|
| `qwen2.5:3b` | 67 | 145 | 0 | 51 / 69 / 1 | 64/67 | 3 |

Rejected claims:

- 1: `cvss_at_least true` on F1 - contradicted: re-ran cvss_at_least(true) on F1: false
- 1: `severity_is true` on F1 - contradicted: re-ran severity_is(true) on F1: false
- 2: `cvss_at_least true` on F1 - contradicted: re-ran cvss_at_least(true) on F1: false
- 2: `internet_exposed True` on F1 - unsupported: F1 carry no internet_exposed field to check internet_exposed against
- 2: `severity_is true` on F1 - contradicted: re-ran severity_is(true) on F1: false
- 3: `cvss_at_least true` on F1 - contradicted: re-ran cvss_at_least(true) on F1: false
- 3: `severity_is true` on F1 - contradicted: re-ran severity_is(true) on F1: false
- 4: `cvss_at_least true` on F1 - contradicted: re-ran cvss_at_least(true) on F1: false
- 4: `asset_unreachable false` on F1 - unsupported: F1 carry no environment field to check asset_unreachable against
- 4: `severity_is true` on F1 - contradicted: re-ran severity_is(true) on F1: false
- 4: `asset_critical true` on A1 - contradicted: re-ran asset_critical(true) on A1: false
- 5: `cvss_at_least true` on F1 - contradicted: re-ran cvss_at_least(true) on F1: false
- 5: `asset_unreachable false` on F1 - unsupported: F1 carry no environment field to check asset_unreachable against
- 5: `severity_is true` on F1 - contradicted: re-ran severity_is(true) on F1: false
- 5: `asset_critical false` on F1 - unsupported: F1 carry no criticality field to check asset_critical against
- 5: `environment_is false` on A1 - contradicted: re-ran environment_is(false) on A1: false
- 7: `cvss_at_least true` on F1 - contradicted: re-ran cvss_at_least(true) on F1: false
- 7: `asset_unreachable false` on F1 - unsupported: F1 carry no environment field to check asset_unreachable against
- 7: `severity_is true` on F1 - contradicted: re-ran severity_is(true) on F1: false
- 7: `environment_is false` on F1 - unsupported: F1 carry no environment field to check environment_is against
- 7: `epss_at_least true` on F1 - unsupported: F1 carry no epss field to check epss_at_least against
- 9: `cvss_at_least true` on F1 - contradicted: re-ran cvss_at_least(true) on F1: false
- 9: `severity_is true` on F1 - contradicted: re-ran severity_is(true) on F1: false
- 10: `asset_critical true` on A1 - contradicted: re-ran asset_critical(true) on A1: false
- 12: `cvss_at_least testing.cvss_score >= 7.0 and testing.cvss_score <= 10.0` on F1, A1 - contradicted: re-ran cvss_at_least(testing.cvss_score >= 7.0 and testing.cvss_score <= 10.0) on F1: false
- 13: `cvss_at_least true` on F1 - contradicted: re-ran cvss_at_least(true) on F1: false
- 13: `asset_critical true` on A1 - contradicted: re-ran asset_critical(true) on A1: false
- 26: `asset_unreachable false` on F1 - unsupported: F1 carry no environment field to check asset_unreachable against
- 9182: `cvss_at_least true` on F1 - unsupported: F1 carry no cvss_score field to check cvss_at_least against
- 9182: `asset_critical true` on F1 - unsupported: F1 carry no criticality field to check asset_critical against
- 9183: `cvss_at_least 7.0` on F1 - unsupported: F1 carry no cvss_score field to check cvss_at_least against
- 9183: `internet_exposed true` on F1 - unsupported: F1 carry no internet_exposed field to check internet_exposed against
- 9184: `cvss_at_least 7.0` on F1 - unsupported: F1 carry no cvss_score field to check cvss_at_least against
- 9184: `asset_critical true` on F1 - unsupported: F1 carry no criticality field to check asset_critical against
- 9184: `internet_exposed true` on F1 - unsupported: F1 carry no internet_exposed field to check internet_exposed against
- 9185: `internet_exposed false` on F1 - unsupported: F1 carry no internet_exposed field to check internet_exposed against
- 9186: `indicator_matched true` on F1 - contradicted: re-ran indicator_matched(true) on F1: false
- 9186: `cvss_at_least false` on A1 - unsupported: A1 carry no cvss_score field to check cvss_at_least against
- 9186: `severity_is true` on F1 - contradicted: re-ran severity_is(true) on F1: false
- 9197: `cvss_at_least true` on F1 - unsupported: F1 carry no cvss_score field to check cvss_at_least against
- 9197: `epss_at_least false` on F1 - unsupported: F1 carry no epss field to check epss_at_least against
- 9197: `asset_critical true` on F1 - unsupported: F1 carry no criticality field to check asset_critical against
- 9197: `severity_is true` on F1 - contradicted: re-ran severity_is(true) on F1: false
- 9201: `cvss_at_least true` on F1 - unsupported: F1 carry no cvss_score field to check cvss_at_least against
- 9201: `severity_is true` on F1 - contradicted: re-ran severity_is(true) on F1: false
- 9205: `internet_exposed true` on F1 - unsupported: F1 carry no internet_exposed field to check internet_exposed against
- 9205: `cvss_at_least true` on F1 - unsupported: F1 carry no cvss_score field to check cvss_at_least against
- 9207: `internet_exposed false` on F1 - unsupported: F1 carry no internet_exposed field to check internet_exposed against
- 9208: `indicator_matched true` on F1 - contradicted: re-ran indicator_matched(true) on F1: false
- 9208: `severity_is false` on F1 - contradicted: re-ran severity_is(false) on F1: false
- 9209: `indicator_matched true` on F1 - contradicted: re-ran indicator_matched(true) on F1: false
- 9209: `internet_exposed false` on F1 - unsupported: F1 carry no internet_exposed field to check internet_exposed against
- 9209: `severity_is true` on F1 - contradicted: re-ran severity_is(true) on F1: false
- 9209: `cvss_at_least true` on F1 - unsupported: F1 carry no cvss_score field to check cvss_at_least against
- 9210: `internet_exposed false` on F1 - unsupported: F1 carry no internet_exposed field to check internet_exposed against
- 9211: `cvss_at_least true` on F1 - unsupported: F1 carry no cvss_score field to check cvss_at_least against
- 9212: `internet_exposed false` on F1 - unsupported: F1 carry no internet_exposed field to check internet_exposed against
- 9212: `cvss_at_least true` on F1 - unsupported: F1 carry no cvss_score field to check cvss_at_least against
- 9213: `internet_exposed false` on F1 - unsupported: F1 carry no internet_exposed field to check internet_exposed against
- 9213: `cvss_at_least true` on F1 - unsupported: F1 carry no cvss_score field to check cvss_at_least against

### Per-case dispositions (rubric rules first)

| finding | rubric rules | `qwen2.5:3b` |
|---|---|---|
| 1 | MONITOR | MONITOR |
| 2 | ESCALATE | MONITOR |
| 3 | ESCALATE | MONITOR |
| 4 | ESCALATE | MONITOR |
| 5 | ESCALATE | MONITOR |
| 6 | MONITOR | ESCALATE |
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
| 9183 | INSUFFICIENT_EVIDENCE | MONITOR |
| 9184 | ESCALATE | ESCALATE |
| 9185 | MONITOR | MONITOR |
| 9186 | INSUFFICIENT_EVIDENCE | MONITOR |
| 9187 | MONITOR | MONITOR |
| 9188 | MONITOR | MONITOR |
| 9189 | MONITOR | MONITOR |
| 9197 | ESCALATE | MONITOR |
| 9201 | ESCALATE | MONITOR |
| 9202 | MONITOR | MONITOR |
| 9203 | MONITOR | MONITOR |
| 9204 | MONITOR | MONITOR |
| 9205 | ESCALATE | ESCALATE |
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
| 9220 | ESCALATE | MONITOR |
| 9221 | ESCALATE | MONITOR |
| 9222 | ESCALATE | MONITOR |
| 9223 | ESCALATE | MONITOR |
| 9256 | MONITOR | ESCALATE |
| 9257 | ESCALATE | MONITOR |
| 9258 | ESCALATE | MONITOR |
| 9259 | MONITOR | ESCALATE |
| 9260 | MONITOR | MONITOR |
| 9270 | MONITOR | MONITOR |
| 9271 | MONITOR | MONITOR |
| 9272 | MONITOR | MONITOR |
| 9273 | MONITOR | MONITOR |
| 9274 | MONITOR | MONITOR |
| 9275 | MONITOR | ESCALATE |
| 9285 | ESCALATE | MONITOR |
| 9286 | ESCALATE | MONITOR |
| 9303 | MONITOR | MONITOR |
| 9304 | MONITOR | MONITOR |
| 9305 | MONITOR | MONITOR |
