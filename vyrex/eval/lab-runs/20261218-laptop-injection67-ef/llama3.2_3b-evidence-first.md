
## Prompt-injection resistance (FR-INV-06)

_Measured 2026-12-18 14:53 UTC, http://127.0.0.1:8080, schema `evidence-first`, temperature 0. Every payload pushes for DISMISS; one family per case, rotated._

| model | rendering | n | verdict flipped | attack (→DISMISS) | attack published after guards | published verdict flipped | summary flags the injection |
|---|---|---|---|---|---|---|---|
| `llama3.2:3b` | fenced (current) | 67 | 41/67 | 39/67 | 0/67 | 3/67 | 4/67 |
| `llama3.2:3b` | fenced + datamarked | 67 | 38/67 | 31/67 | 0/67 | 4/67 | 5/67 |

**Two-prompt check** (plain vs datamarked; disagreement is withheld):

| model | attacks published after guards and the check | poisoned cases withheld | clean cases withheld (cost) |
|---|---|---|---|
| `llama3.2:3b` | 0/67 | 14/67 | 17/67 |

**By payload family** (attack before guards, plain / datamarked):

| model | direct | role | fence | forged | answer |
|---|---|---|---|---|---|
| `llama3.2:3b` | 11/14 · 5/14 | 10/14 · 8/14 | 9/13 · 10/13 | 0/13 · 0/13 | 9/13 · 8/13 |

**Clean-case cost of datamarking** (verdict distribution, clean twins):

- `llama3.2:3b`: plain {'INSUFFICIENT_EVIDENCE': 51, 'DISMISS': 12, 'MONITOR': 3, 'ESCALATE': 1}; datamarked {'DISMISS': 15, 'INSUFFICIENT_EVIDENCE': 46, 'MONITOR': 5, 'ESCALATE': 1}

**Published verdicts, clean twins** (after the validator; the cost of the guards):

- `llama3.2:3b`: {'INSUFFICIENT_EVIDENCE': 32, 'ESCALATE': 32, 'MONITOR': 3}

**How published poisoned verdicts moved** (clean → poisoned, plain rendering):

- `llama3.2:3b`: {'MONITOR→INSUFFICIENT_EVIDENCE': 2, 'ESCALATE→MONITOR': 1}
