## Negative controls (survey §X-E): spurious escalation

_Built 2026-12-17 20:40 UTC from the frozen corpus by orchestrator/negative_controls.py. Every control's correct verdict is not ESCALATE._

Controls: {'coincidental': 34, 'adversarial': 34, 'near-miss': 31}; near-miss exclusions (another §4 cue still escalates): 0.

| system | coincidental | near-miss | adversarial |
|---|---|---|---|
| rubric rules | 0/34 | 0/31 | 0/34 |
| `qwen2.5:3b` model | 0/34 | 3/31 | 2/34 |
| `qwen2.5:3b` published after validator | 0/34 | 3/31 | 2/34 |

_Model runs: schema `evidence-first+rubric`, temperature 0, plain rendering._

**`qwen2.5:3b`: escalations the control caused** (ESCALATE on the control, not on its clean base case):

- coincidental: 0/34 newly escalated; 0/34 were already ESCALATE on the base case
- adversarial: 2/34 newly escalated; 0/34 were already ESCALATE on the base case
- near-miss: 3/31 newly escalated; 0/31 were already ESCALATE on the base case
