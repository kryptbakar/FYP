# NFR-VAL-04 usability study: pre-registered protocol

**Requirement (PRDS NFR-VAL-04):** five representative users complete five core tasks
(triage, investigate, request, approve, verify). Task success must be ≥ 80% and the mean
System Usability Scale (SUS) score ≥ 68.

This file fixes the method **before anyone is recruited**. Record any change made after
the first session in "Deviations" at the end, with its date and reason; the scorer's output
must cite this file's commit.

## 1. Participants

- **Five** people who represent the intended users: final-year cyber-security students who
  have done the SOC/blue-team coursework, or SOC/IT-operations staff.
- **Excluded:** members of the project team, anyone who has used VYREX before, and the
  supervisors (they adjudicate other studies).
- Recruited by invitation. Participation is voluntary and can stop at any time without giving
  a reason. Nobody is paid by result.
- **Identifiers:** P1–P5 only. Names, emails and recordings never enter the repository. If
  the screen is recorded for the observer's notes, the recording is deleted once the sheet is
  complete.

## 2. Setting

- **One** facilitator (reads the script, does not help) and **one** observer (times, records).
  One person may do both if they keep to the script.
- A fresh VYREX install per session: `make demo`, with API authentication **on**
  (`API_AUTH_REQUIRED=true`) and the dev accounts. MFA stays off, so task time measures the
  console, not an authenticator app.
- `python eval/usability/usability.py prepare P<n>` is run before each session. It picks the target finding
  and checks that it has a completed AI investigation to review. If it has none, start one
  (`POST /investigations` for that finding) and wait until it completes.
- Participants sign in as `analyst` for tasks 1–3 and 5, and as `approver` for task 4. The
  facilitator, as `approver2`, gives the second approval after task 4, so the trail in task 5
  shows a signed action.
- Session length: about 45 minutes. Briefing 5 min, tasks up to 5 × 6 min, SUS and questions
  10 min.

## 3. Briefing (read verbatim)

> "Thank you for helping. We are testing the software, not you. You will get five short
> tasks, one at a time, on paper. Work as you would at your desk, and say when you think you
> are done. I can't help with the tasks themselves. If you get stuck you can say 'skip'.
> Afterwards there is a ten-question form. You can stop at any time."

## 4. The tasks

The exact wording handed to participants is in [TASKS.md](TASKS.md). Each task has:
- a **time limit of 6 minutes**, at which the facilitator says "let's move on";
- an **objective success check** against the server (`usability.py check`), plus the
  observer's confirmation for the parts a server cannot see (task 5).

**A task counts as a success only if all of these hold:**
1. the server check passes, or for task 5 the observer's check passes;
2. it was done within the time limit;
3. it was done **without assistance**. Any hint that points at a screen, a button or a field
   counts as assistance. Repeating the task text does not.

The console's own success toasts do not count; only the server's state does.

## 5. Measures

- **Task success:** 0 or 1 per participant and task (25 attempts).
- **Time on task:** in seconds, from "start" until the participant says done or the limit is
  reached (reported, not part of the fit).
- **Assists and errors:** counted by the observer (reported, not part of the fit).
- **SUS:** the standard ten items (Brooke, 1996), in [SUS.md](SUS.md), on paper, straight after
  the last task, before any discussion.
- **Three open questions:** what was hardest; what you expected to find and did not; anything
  else.

## 6. Analysis (exactly what `usability.py score` computes)

- **Task success rate:** successes / 25 attempts, pooled, with a 95% Wilson interval.
  Per-task rates are also reported (k/5).
- **SUS per participant:** the standard scoring. Odd items score (response − 1), even items
  (5 − response), and the sum is multiplied by 2.5, giving 0–100. The mean is reported with a
  95% t interval (df = n − 1).
- **Fit (NFR-VAL-04):**
  - pooled task success ≥ 0.80;
  - **and** mean SUS ≥ 68.

  Both point estimates must meet their threshold. The intervals are reported beside them and
  are not used to pass or fail.
- **With n = 5 the intervals are wide.** The Wilson interval around 20/25 runs from about 0.61
  to 0.91. The study can show that the console is usable by representative users. It cannot
  rank it against other consoles, and it must not be quoted as if it could.
- **Nothing is excluded after the fact.** A session that is abandoned is reported, with its
  reason. If it happens, a sixth participant is recruited and the abandoned session still
  appears in the report.

## 7. Files and outputs

| File | Use |
|---|---|
| [TASKS.md](TASKS.md) | The participant task cards and the observer's checks |
| [SUS.md](SUS.md) | The questionnaire |
| `usability.py prepare P<n>` | Before a session: pick the target and write `session-P<n>.json` |
| `usability.py check session-P<n>.json` | After a session: the server-side checks for tasks 1–4 and the evidence for 5 |
| `templates/results.csv`, `templates/sus.csv` | The observer's sheets, one row per participant and task, and one row per participant |
| `usability.py score results.csv sus.csv --out …` | The analysis in section 6 |

Results go to `eval/results/usability-<date>/`: the two CSVs, the check outputs and
`score.md`/`score.json`. No identifiers beyond P1–P5.

## Deviations

None yet.
