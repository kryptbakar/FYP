# Detection measurement 2: pre-registration (20 December 2026)

Written and committed before any sensor, rule or correlation work for it started. The first
measurement (`../plan.yaml`: 6 of 29, then 8 of 29 post-hoc) stays on record as it is.

## Why a second one

The 29 tests of the first plan have been read, scored and used to improve rules. A higher
number on them would show only that known gaps were closed. This measurement develops on one
set of attacks and reports the result on others.

## The sets (`split.yaml`, made by `../select_tests.py`)

| Set | Tests | Techniques | Use |
|---|---|---|---|
| `dev` | 328 | 82 | read, run and tuned on freely; its score is never a headline |
| `holdout` | 76 | 31 | Atomic Red Team, technique families absent from `dev`; run once, after the freeze |
| `caldera` | 34 | 27 | MITRE Caldera stockpile, a second author; run once, after the freeze. 19 tests are in `dev` families, so the other 15 are also reported alone |

Selection is by hash of the technique family and by mechanical exclusion rules, so nobody chose
the sealed tests. Their commands are not read, printed or run before the freeze.

Benign activity, for false alarms, is split the same way:
- `benign-dev`: routine administration and half of a public corpus of real shell one-liners;
- `benign-holdout`: the other half of that corpus (by hash of the command) and a package,
  service and build workload fixed before the freeze, both run after it.

## Freeze

A commit whose message starts with `FREEZE detection v2`. After it: no change to the agent's
collectors, the rules, the correlation, the thresholds or the scorer until the sealed sets have
been run. If a fault of the harness (not a missed detection) forces a re-run, the first run is
kept and the reason is written in the result. Later improvements are new versions, reported as
post-hoc for these sets.

## Definitions

- **Valid test.** It is attempted on the victim after its own prerequisites were installed by
  its own commands. It is *invalid* if a prerequisite check still fails, or the command exits
  126 or 127 (nothing was there to run). Decided by the runner before scoring. The count of
  invalid tests is reported, and the rate over all attempted tests beside the rate over valid ones.
- **Detected.** At least one finding whose matching event lies in the test's window, on the
  victim. Reported at two levels: **any** severity (LOW and above), as in the first
  measurement, and **MEDIUM and above**, what an analyst is asked to look at.
- **Technique detected.** At least one of its valid tests is detected.
- **Chance level.** Empty windows (the command `true` over the same SSH path) are mixed into the
  run. The share of them that "detect" something is printed beside the result.
- **Time to detect.** First finding stored minus test start.
- **False alarm rate.** Share of benign commands with a finding of MEDIUM or above, and of any
  severity, in their window.

## Fit criteria (NFR-VAL-02), fixed now

1. At least 20 techniques, run from a second machine against a victim VM.
2. At least 70% of valid `holdout` tests detected at any severity.
3. Median time to detect at most 5 minutes.
4. New, so that (2) cannot be reached by alerting on everything: at most 2% of `benign-holdout`
   commands raise a MEDIUM or higher finding.

All four numbers, their 95% intervals (Wilson) and every missed test are reported whatever they
turn out to be.

## Known limits

- Atomic Red Team is public, and SigmaHQ authors and the author of these rules know it in
  general. The sealed tests are unseen in this work, not unseeable. Caldera is the second check.
- Atomic tests are single steps run by name. They are noisier than a careful intruder.
- One victim distribution (Debian 12), one host, short duration.

## Amendments before the freeze

**A1 (20 December 2026): one sealed test was seen by mistake.** While checking the format of
`attacks.json`, the author printed its first ten entries, and one of them belongs to `holdout`:
T1001.002, `4ff61684-ad91-405c-9fbc-048354ff1d07`. It is no longer unseen. Its family (T1001, that
one test) is taken out of the headline: the sealed `holdout` is now **75 tests, 30 techniques**.
The test is still run and its result is printed on its own line. Development now uses a separate
file that holds only `dev`.

**A2 (20 December 2026): how a command reaches the victim.** The text above did not say. The
headline run sends each test as measurement 1 did: the script goes to `sh` or `bash` on standard
input, over SSH, as root. That is the harder case, because shell built-ins then never appear on a
command line. Each sealed set is run a second time with the script as `sh -c '...'`, which is how
the Atomic Red Team runner and the Caldera agent start it. The second number is reported beside
the first and never in place of it.

**A3 (20 December 2026): keeping one test out of the next one's window.** Two faults of the runner
were found on `dev`. A test that set the victim's clock to 1971 left it there, so the next test was
scored in the wrong minute. A test that timed out went on working in the background and raised
findings in later windows. Both could hide a miss or invent a hit. Now, after each test's window has
closed, the runner kills what earlier logins left running and puts the victim's clock back, and it
logs every clock repair. Neither step happens inside a window. The attacking machine of criterion 1
is the host computer, over SSH; the victim is a virtual machine with its own kernel.
