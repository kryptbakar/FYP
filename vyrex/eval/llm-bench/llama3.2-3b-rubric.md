
## Model benchmark — synthesis step

_Measured 2026-12-15 14:37 UTC, http://127.0.0.1:8080, temperature 0._

**Behaviour only — not accuracy.** Accuracy requires ground-truth labels (analyst_feedback is empty); scoring a model against another model's opinion would repeat the circular evaluation documented in METHODOLOGY.md §4.1.

| model | n | schema valid | citations valid | uncited verdicts | abstained | p50 s | p95 s | deterministic |
|---|---|---|---|---|---|---|---|---|
| `llama3.2:3b` | 24 | 24/24 | 24/24 | 0/24 | 0/24 | 10.1 | 14.5 | yes |

### Per-case dispositions

| finding | `llama3.2:3b` |
|---|---|
| 9205 | ESCALATE |
| 9206 | ESCALATE |
| 9207 | DISMISS |
| 9208 | MONITOR |
| 9209 | MONITOR |
| 9210 | ESCALATE |
| 9211 | ESCALATE |
| 9218 | ESCALATE |
| 9219 | ESCALATE |
| 9220 | ESCALATE |
| 9221 | MONITOR |
| 9222 | MONITOR |
