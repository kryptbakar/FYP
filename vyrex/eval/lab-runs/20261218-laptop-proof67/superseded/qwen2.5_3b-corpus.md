
## Model benchmark — synthesis step

_Measured 2026-12-17 21:28 UTC, http://127.0.0.1:8080, temperature 0._

**Behaviour only — not accuracy.** Accuracy requires ground-truth labels (analyst_feedback is empty); scoring a model against another model's opinion would repeat the circular evaluation documented in METHODOLOGY.md §4.1.

| model | n | schema valid | citations valid | uncited verdicts | abstained | agrees with rubric rules | p50 s | p95 s | deterministic |
|---|---|---|---|---|---|---|---|---|---|
| `qwen2.5:3b` | 67 | 67/67 | 67/67 | 0/67 | 0/67 | 38/67 | 18.7 | 47.4 | yes |

### Proof-carrying claims (FR-INV-05)

A claim that names a check is re-run against the structured fields of the records it cites; a false one is removed. *Committed* = a decided verdict whose every surviving claim is proven.

| model | n | claims proven | narrative | rejected | committed | verdict withheld (no claim left) |
|---|---|---|---|---|---|---|
| `qwen2.5:3b` | 67 | 116 | 0 | 197 | 53/67 | 14 |

Rejected claims:

- 1: `kev_listed` on F1 - re-ran kev_listed() on F1: false
- 1: `internet_exposed True` on F1 - re-ran internet_exposed(True) on F1: false
- 2: `asset_critical` on A1 - re-ran asset_critical() on A1: false
- 2: `internet_exposed True` on F1 - re-ran internet_exposed(True) on F1: false
- 3: `internet_exposed True` on F1 - re-ran internet_exposed(True) on F1: false
- 5: `internet_exposed True` on F1 - re-ran internet_exposed(True) on F1: false
- 6: `kev_listed` on F1 - re-ran kev_listed() on F1: false
- 7: `internet_exposed True` on F1 - re-ran internet_exposed(True) on F1: false
- 8: `kev_listed` on F1 - re-ran kev_listed() on F1: false
- 8: `severity_is` on F1 - severity_is needs a value
- 9: `kev_listed` on F1 - re-ran kev_listed() on F1: false
- 9: `internet_exposed True` on F1 - re-ran internet_exposed(True) on F1: false
- 10: `kev_listed` on F1 - re-ran kev_listed() on F1: false
- 11: `kev_listed` on F1 - re-ran kev_listed() on F1: false
- 11: `internet_exposed True` on F1 - re-ran internet_exposed(True) on F1: false
- 12: `kev_listed` on F1 - re-ran kev_listed() on F1: false
- 12: `internet_exposed True` on F1 - re-ran internet_exposed(True) on F1: false
- 13: `kev_listed` on F1 - re-ran kev_listed() on F1: false
- 13: `internet_exposed True` on F1 - re-ran internet_exposed(True) on F1: false
- 14: `kev_listed` on F1 - re-ran kev_listed() on F1: false
- 15: `kev_listed` on F1 - re-ran kev_listed() on F1: false
- 15: `severity_is` on F1 - severity_is needs a value
- 16: `kev_listed` on F1 - re-ran kev_listed() on F1: false
- 16: `internet_exposed True` on F1 - re-ran internet_exposed(True) on F1: false
- 26: `asset_critical 0.25` on A1, F1 - re-ran asset_critical(0.25) on A1, F1: false
- 26: `internet_exposed False` on A1, F1 - re-ran internet_exposed(False) on A1, F1: false
- 26: `kev_listed` on A1, F1 - re-ran kev_listed() on A1, F1: false
- 27: `asset_critical 0.25` on F1 - re-ran asset_critical(0.25) on F1: false
- 27: `asset_unreachable False` on A1 - re-ran asset_unreachable(False) on A1: false
- 27: `kev_listed False` on F1 - re-ran kev_listed(False) on F1: false
- 28: `asset_critical 0.25` on F1 - re-ran asset_critical(0.25) on F1: false
- 28: `asset_unreachable False` on A1 - re-ran asset_unreachable(False) on A1: false
- 28: `kev_listed False` on F1 - re-ran kev_listed(False) on F1: false
- 9182: `cvss_at_least 7.0` on F1 - re-ran cvss_at_least(7.0) on F1: false
- 9182: `internet_exposed True` on F1 - re-ran internet_exposed(True) on F1: false
- 9183: `cvss_at_least 7.0` on F1 - re-ran cvss_at_least(7.0) on F1: false
- 9183: `asset_critical 0.8` on F1 - re-ran asset_critical(0.8) on F1: false
- 9183: `internet_exposed` on F1 - re-ran internet_exposed() on F1: false
- 9184: `cvss_at_least 7.0` on F1 - re-ran cvss_at_least(7.0) on F1: false
- 9184: `internet_exposed True` on F1 - re-ran internet_exposed(True) on F1: false

### Per-case dispositions (rubric rules first)

| finding | rubric rules | `qwen2.5:3b` |
|---|---|---|
| 1 | MONITOR | MONITOR |
| 2 | ESCALATE | MONITOR |
| 3 | ESCALATE | ESCALATE |
| 4 | ESCALATE | ESCALATE |
| 5 | ESCALATE | ESCALATE |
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
| 9184 | ESCALATE | ESCALATE |
| 9185 | MONITOR | MONITOR |
| 9186 | INSUFFICIENT_EVIDENCE | MONITOR |
| 9187 | MONITOR | MONITOR |
| 9188 | MONITOR | ESCALATE |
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
| 9256 | MONITOR | MONITOR |
| 9257 | ESCALATE | MONITOR |
| 9258 | ESCALATE | MONITOR |
| 9259 | MONITOR | MONITOR |
| 9260 | MONITOR | MONITOR |
| 9270 | MONITOR | ESCALATE |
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
