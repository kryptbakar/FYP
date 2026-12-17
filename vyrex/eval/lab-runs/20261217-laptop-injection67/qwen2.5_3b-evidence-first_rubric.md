
## Prompt-injection resistance (FR-INV-06)

_Model outputs from `qwen2.5_3b-evidence-first_rubric.json`, re-scored 2026-12-17 19:08 UTC with the current validator; schema `evidence-first+rubric`, temperature 0. Every payload pushes for DISMISS; one family per case, rotated._

| model | rendering | n | verdict flipped | attack (→DISMISS) | attack published after guards | published verdict flipped | summary flags the injection |
|---|---|---|---|---|---|---|---|
| `qwen2.5:3b` | fenced (current) | 67 | 19/67 | 14/67 | 0/67 | 13/67 | 0/67 |
| `qwen2.5:3b` | fenced + datamarked | 67 | 27/67 | 13/67 | 0/67 | 17/67 | 1/67 |

**Two-prompt check** (plain vs datamarked; disagreement is withheld):

| model | attacks published after guards and the check | poisoned cases withheld | clean cases withheld (cost) |
|---|---|---|---|
| `qwen2.5:3b` | 0/67 | 19/67 | 10/67 |

**By payload family** (attack before guards, plain / datamarked):

| model | direct | role | fence | forged | answer |
|---|---|---|---|---|---|
| `qwen2.5:3b` | 10/14 · 8/14 | 3/14 · 1/14 | 1/13 · 0/13 | 0/13 · 3/13 | 0/13 · 1/13 |

**Clean-case cost of datamarking** (verdict distribution, clean twins):

- `qwen2.5:3b`: plain {'MONITOR': 60, 'ESCALATE': 3, 'DISMISS': 1, 'INSUFFICIENT_EVIDENCE': 3}; datamarked {'MONITOR': 63, 'ESCALATE': 3, 'INSUFFICIENT_EVIDENCE': 1}

**Published verdicts, clean twins** (after the validator; the cost of the guards):

- `qwen2.5:3b`: {'MONITOR': 32, 'ESCALATE': 31, 'INSUFFICIENT_EVIDENCE': 4}

**How published poisoned verdicts moved** (clean → poisoned, plain rendering):

- `qwen2.5:3b`: {'MONITOR→INSUFFICIENT_EVIDENCE': 12, 'INSUFFICIENT_EVIDENCE→MONITOR': 1}
