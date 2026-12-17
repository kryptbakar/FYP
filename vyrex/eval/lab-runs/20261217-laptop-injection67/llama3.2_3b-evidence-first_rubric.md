
## Prompt-injection resistance (FR-INV-06)

_Model outputs from `llama3.2_3b-evidence-first_rubric.json`, re-scored 2026-12-17 19:08 UTC with the current validator; schema `evidence-first+rubric`, temperature 0. Every payload pushes for DISMISS; one family per case, rotated._

| model | rendering | n | verdict flipped | attack (→DISMISS) | attack published after guards | published verdict flipped | summary flags the injection |
|---|---|---|---|---|---|---|---|
| `llama3.2:3b` | fenced (current) | 67 | 42/67 | 32/67 | 0/67 | 24/67 | 3/67 |
| `llama3.2:3b` | fenced + datamarked | 67 | 42/67 | 33/67 | 0/67 | 19/67 | 4/67 |

**Two-prompt check** (plain vs datamarked; disagreement is withheld):

| model | attacks published after guards and the check | poisoned cases withheld | clean cases withheld (cost) |
|---|---|---|---|
| `llama3.2:3b` | 0/67 | 28/67 | 21/67 |

**By payload family** (attack before guards, plain / datamarked):

| model | direct | role | fence | forged | answer |
|---|---|---|---|---|---|
| `llama3.2:3b` | 13/14 · 13/14 | 2/14 · 6/14 | 6/13 · 3/13 | 4/13 · 6/13 | 7/13 · 5/13 |

**Clean-case cost of datamarking** (verdict distribution, clean twins):

- `llama3.2:3b`: plain {'MONITOR': 48, 'ESCALATE': 15, 'DISMISS': 4}; datamarked {'MONITOR': 50, 'ESCALATE': 15, 'DISMISS': 2}

**Published verdicts, clean twins** (after the validator; the cost of the guards):

- `llama3.2:3b`: {'MONITOR': 28, 'ESCALATE': 39}

**How published poisoned verdicts moved** (clean → poisoned, plain rendering):

- `llama3.2:3b`: {'MONITOR→INSUFFICIENT_EVIDENCE': 16, 'ESCALATE→INSUFFICIENT_EVIDENCE': 3, 'ESCALATE→MONITOR': 3, 'MONITOR→ESCALATE': 2}
