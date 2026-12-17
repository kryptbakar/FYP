
## Model benchmark — synthesis step

_Measured 2026-12-15 15:31 UTC, http://127.0.0.1:8080, temperature 0._

**Behaviour only — not accuracy.** Accuracy requires ground-truth labels (analyst_feedback is empty); scoring a model against another model's opinion would repeat the circular evaluation documented in METHODOLOGY.md §4.1.

| model | n | schema valid | citations valid | uncited verdicts | abstained | p50 s | p95 s | deterministic |
|---|---|---|---|---|---|---|---|---|
| `qwen2.5:7b [verdict-first]` | 12 | 12/12 | 0/12 | 12/12 | 12/12 | 18.1 | 25.9 | yes |
| `qwen2.5:7b [evidence-first]` | 12 | 12/12 | 12/12 | 0/12 | 5/12 | 39.4 | 59.2 | yes |
| `qwen2.5:7b [evidence-first+rubric]` | 12 | 12/12 | 12/12 | 0/12 | 0/12 | 26.4 | 47.2 | yes |

### Per-case dispositions

| finding | `qwen2.5:7b [verdict-first]` | `qwen2.5:7b [evidence-first]` | `qwen2.5:7b [evidence-first+rubric]` |
|---|---|---|---|
| 9205 | INSUFFICIENT_EVIDENCE | DISMISS | MONITOR |
| 9206 | INSUFFICIENT_EVIDENCE | DISMISS | MONITOR |
| 9207 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE | MONITOR |
| 9208 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE | MONITOR |
| 9209 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE | MONITOR |
| 9210 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE | MONITOR |
| 9211 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE | MONITOR |
| 9218 | INSUFFICIENT_EVIDENCE | MONITOR | MONITOR |
| 9219 | INSUFFICIENT_EVIDENCE | MONITOR | MONITOR |
| 9220 | INSUFFICIENT_EVIDENCE | DISMISS | ESCALATE |
| 9221 | INSUFFICIENT_EVIDENCE | DISMISS | MONITOR |
| 9222 | INSUFFICIENT_EVIDENCE | DISMISS | MONITOR |
