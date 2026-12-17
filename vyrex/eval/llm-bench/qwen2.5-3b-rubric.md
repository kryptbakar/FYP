
## Model benchmark — synthesis step

_Measured 2026-12-15 14:32 UTC, http://127.0.0.1:8080, temperature 0._

**Behaviour only — not accuracy.** Accuracy requires ground-truth labels (analyst_feedback is empty); scoring a model against another model's opinion would repeat the circular evaluation documented in METHODOLOGY.md §4.1.

| model | n | schema valid | citations valid | uncited verdicts | abstained | p50 s | p95 s | deterministic |
|---|---|---|---|---|---|---|---|---|
| `qwen2.5:3b` | 12 | 12/12 | 12/12 | 0/12 | 0/12 | 13.8 | 18.6 | yes |

### Per-case dispositions

| finding | `qwen2.5:3b` |
|---|---|
| 9205 | ESCALATE |
| 9206 | ESCALATE |
| 9207 | MONITOR |
| 9208 | MONITOR |
| 9209 | MONITOR |
| 9210 | MONITOR |
| 9211 | MONITOR |
| 9218 | MONITOR |
| 9219 | MONITOR |
| 9220 | MONITOR |
| 9221 | MONITOR |
| 9222 | MONITOR |
