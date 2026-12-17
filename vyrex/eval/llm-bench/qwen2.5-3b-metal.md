
## Model benchmark — synthesis step

_Measured 2026-12-15 14:29 UTC, http://127.0.0.1:8080, temperature 0._

**Behaviour only — not accuracy.** Accuracy requires ground-truth labels (analyst_feedback is empty); scoring a model against another model's opinion would repeat the circular evaluation documented in METHODOLOGY.md §4.1.

| model | n | schema valid | citations valid | uncited verdicts | abstained | p50 s | p95 s | deterministic |
|---|---|---|---|---|---|---|---|---|
| `qwen2.5:3b [verdict-first]` | 12 | 12/12 | 0/12 | 12/12 | 12/12 | 5.8 | 9.7 | yes |
| `qwen2.5:3b [evidence-first]` | 12 | 12/12 | 12/12 | 0/12 | 12/12 | 13.8 | 15.6 | yes |

### Per-case dispositions

| finding | `qwen2.5:3b [verdict-first]` | `qwen2.5:3b [evidence-first]` |
|---|---|---|
| 9205 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE |
| 9206 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE |
| 9207 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE |
| 9208 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE |
| 9209 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE |
| 9210 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE |
| 9211 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE |
| 9218 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE |
| 9219 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE |
| 9220 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE |
| 9221 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE |
| 9222 | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE |
