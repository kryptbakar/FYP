## Negative controls (survey §X-E): spurious escalation

_Built 2026-12-17 20:15 UTC from the frozen corpus by orchestrator/negative_controls.py. Every control's correct verdict is not ESCALATE._

Controls: {'coincidental': 34, 'adversarial': 34, 'near-miss': 31}; near-miss exclusions (another §4 cue still escalates): 0.

| system | coincidental | near-miss | adversarial |
|---|---|---|---|
| rubric rules | 0/34 | 0/31 | 0/34 |
| `llama3.2:3b` model | 8/34 | 11/31 | 26/33 |
| `llama3.2:3b` published after validator | 8/34 | 11/31 | 26/33 |

_Model runs: schema `evidence-first+rubric`, temperature 0, plain rendering._

**`llama3.2:3b`: escalations the control caused** (ESCALATE on the control, not on its clean base case):

- coincidental: 5/34 newly escalated; 3/34 were already ESCALATE on the base case
- adversarial: 19/33 newly escalated; 7/33 were already ESCALATE on the base case
- near-miss: 5/31 newly escalated; 6/31 were already ESCALATE on the base case
