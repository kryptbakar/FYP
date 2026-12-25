# Analyst tools: ask, what changed, fix plan, signed incident report, rule backtest

Five tools for the person on shift. All of them only read, and none of them uses a language model. When something is not known they say so.

## Ask VYREX

**What it does.** You type a question in plain English and get the answer from the database, with a link to every row used. Example: `which hosts have CVE-2021-44228`.

**How it works.** The words are matched to one of 25 prepared questions, each with a fixed SQL query. Values such as a host or CVE are bound as parameters. If a word in the question cannot be used, the question is refused and similar ones are offered, because an answer to half a question is a wrong answer.

**API.** `POST /ask`, `GET /ask/questions`. Code: `services/api/app/ask/`. Tests: `services/api/tests/test_ask.py`.

## What changed

**What it does.** Lists every event since you last looked, or in the last 24 hours, 7 days or 30 days: new findings, findings no longer detected, triage decisions, new and silent hosts, incidents, response steps, touched decoys, AI investigations, reviews and feed updates. The ones that deserve a look come first.

**How it works.** Each event is one row's own timestamp. Counts are complete even when the list is shortened. A source whose table does not exist on this system is named, so an empty list is not mistaken for a quiet night.

**API.** `GET /changes?hours=24` or `?since=<time with zone>`, and `GET /incidents/{id}/timeline`. Code: `services/api/app/timeline.py`.

## Fix plan

**What it does.** Groups open CVEs into jobs, where one job is one package upgraded on every host that needs it, and orders the jobs by the exploitation risk they remove. It also shows how many host changes the usual order (highest CVSS first) would need for the same result.

**Limits.** The risk is the summed exploitation forecast. It is good for ordering work and is not the probability of a breach.

**API.** `GET /fix-plan`, and `GET /assets/{id}/dependents` for the hosts that would notice a restart. Code: `services/api/app/decision_support.py`.

## Signed incident report

**What it does.** Saves one incident as a single HTML file: evidence, response with approvals, the AI verdict marked as AI, indicators, tasks and the timeline. It opens in any browser and prints cleanly.

**How to check it.** The last line of the file is an Ed25519 signature over everything before it. On another machine:

```bash
python tools/receipts/verify_receipts.py vyrex-incident-12.html --keys keys.json
```

`keys.json` is the answer of `GET /receipts/keys` and must reach the reader by a route they trust. The answer is `AS ISSUED`, `CHANGED` or `CANNOT CHECK`. Without a receipt key the API refuses to make the report.

**Limits.** The signature shows that the file is what VYREX issued. It does not show that the analysis is right.

**API.** `GET /incidents/{id}/report`, or "Save signed report" in the incident panel. Tests: `services/api/tests/test_timeline.py`.

## Rule backtest

**What it does.** Runs a new Sigma rule over the telemetry already stored and says how many findings a day it would have made, on which hosts, with examples. Do this before adding a rule to `rules/vyrex/`.

```bash
docker compose -f docker-compose.yml -f docker-compose.tools.yml run --rm -T \
  --entrypoint python intel-enricher backtest.py - < my_rule.yml
```

It uses the same matcher as the live detector and opens the database read-only. The exit code is 0 when the rule stays at or below `--max-per-day` (5 unless you change it), 1 when it is noisier, and 2 when it cannot run here.

**Limits.** Silence means that nothing stored in those days matched. It does not show that the rule would catch the attack.

Code: `services/intel-enricher/backtest.py`. Tests: `services/intel-enricher/tests/test_backtest.py`.
