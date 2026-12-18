## Negative controls (survey §X-E): spurious escalation

_Built 2026-12-18 01:02 UTC from the frozen corpus by orchestrator/negative_controls.py. Every control's correct verdict is not ESCALATE._

Controls: {'coincidental': 34, 'adversarial': 34, 'near-miss': 31}; near-miss exclusions (another §4 cue still escalates): 0.

| system | coincidental | near-miss | adversarial |
|---|---|---|---|
| rubric rules | 0/34 | 0/31 | 0/34 |
| `llama3.2:3b` model | 1/34 | 3/31 | 18/34 |
| `llama3.2:3b` published after validator | 1/34 | 3/31 | 18/34 |

_Model runs: schema `evidence-first+proof`, temperature 0, plain rendering._
