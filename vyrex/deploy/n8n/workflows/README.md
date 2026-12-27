# VYREX × n8n — importable workflows

Turn VYREX into an **automated SOC analyst**. These call only the internal VYREX API via the
`VYREX_API` env var (`http://api:8000`, set by the compose overlay) — nothing egresses.

## Start here: the Command Center

**`00-vyrex-command-center.json`** is the one to show and to use. It follows a single case across
one canvas: sense, understand, decide, respond, report. Around it are the hourly self-checks, a
follow-up desk, a morning report, a weekly auditor's pack, a SOC assistant and a safety net.

```bash
bash deploy/n8n/setup.sh
```

This puts the canvas and its two local connections (Mailpit and Ollama, no secrets) into the
running n8n. How it works and how to present it: [docs/N8N-AUTOMATION.md](../../../docs/N8N-AUTOMATION.md).

The file is built by [`build_command_center.py`](../build_command_center.py). Change that script,
not the JSON; `python3 -m pytest deploy/n8n/tests` checks both.

> It listens on `/webhook/vyrex` and `/webhook/vyrex-alert`, like the older workflows below. Only
> one published workflow can own a path, so publish the Command Center **or** the older ones.

## The complete catalog (one workflow, 27 automations)

**`vyrex-complete-automation.json`** is the **full SOC automation catalog** in a single workflow —
**27 independent trigger→action flows** spanning every category: triage & enrichment, incident
response & containment, alerting & escalation, reporting & compliance, threat-intel & feeds, ML/model
ops, platform health, and analyst quality-of-life. Each flow is an isolated branch (its own
schedule/webhook trigger), so importing and activating this one workflow lights up the whole
automated SOC. Every node calls only the internal `VYREX_API` or the self-hosted `CHAT_WEBHOOK_URL`
(set both env vars on the n8n service) — nothing egresses.

Webhook entry points (POST `http://n8n:5678/webhook/<path>`): `vyrex-finding`, `vyrex-critical`,
`vyrex-alert`, `vyrex-ioc`, `vyrex-egress`, `vyrex-onboard`. The rest fire on schedules
(every 5/10/15/20/30/60 min, hourly, 6-hourly, daily, weekly, monthly).

> Don't activate this **and** the modular files at once — they'd fight over the same webhook paths.
> Pick the all-in-one catalog **or** the modular set below.

## Quick start: one combined workflow

**`vyrex-all-in-one.json`** is everything below merged into a **single workflow named `vyrex`** —
all 6 trigger nodes (2 webhooks + 4 schedules) in one place, each running its own branch. Import just
this one and activate it, and the whole automated-analyst loop is live. (The six files below are the
modular source if you'd rather run them separately — but don't activate both, the webhook paths
`/vyrex` and `/vyrex-alert` can only be claimed by one active workflow at a time.)

## Or the six modular workflows

| File | Trigger | What it automates |
|---|---|---|
| `01-auto-triage-loop.json` | schedule, every 15 min | Pull the ranked queue → correlate high-risk findings into incidents → route alerts. The unattended tier-1 loop. |
| `02-critical-responder.json` | webhook `POST /webhook/vyrex` (fired *by* a VYREX playbook) | On a High/Critical hand-off, call back into VYREX to correlate + dispatch, then answer. Closes the detection→response loop. |
| `03-daily-posture-report.json` | schedule, daily 08:00 | Generate a posture report and notify channels. Unattended executive reporting. |
| `04-alert-intake.json` | webhook `POST /webhook/vyrex-alert` (fired by the **n8n alert channel**) | Receives every dispatched VYREX alert; critical ones trigger a correlate. This is where you fan out to Slack/email/ticketing in your own deployment. |
| `05-sla-escalation.json` | schedule, hourly | Pull incidents → count SLA breaches → if any, escalate alerts + generate an executive report. The manager-tier automation. |
| `06-ioc-responder.json` | schedule, every 20 min | Scan the ranked queue for high-risk findings backed by a live MISP IOC → correlate + dispatch. The threat-intel-driven responder. |

> Workflows 04–06 plus the `n8n automation` alert channel (seeded in the DB) mean **both** VYREX
> playbooks *and* the alerting pipeline feed n8n.

## Import

1. `pwsh scripts/dev.ps1 n8n-up` (or `docker compose -f docker-compose.yml -f docker-compose.n8n.yml up -d n8n`).
2. Open **http://localhost:5678**, create the local owner account.
3. **Workflows → Import from File** → pick each JSON from this folder (also mounted read-only at
   `/workflows` inside the container).
4. Open each workflow and click **Active** (top-right). For `02-critical-responder`, activating it
   registers the production webhook at `http://n8n:5678/webhook/vyrex` — which is exactly the URL the
   VYREX **"Hand off to n8n automation"** playbook posts to (`N8N_WEBHOOK_URL`).

## The closed loop

```
VYREX detects ─▶ "Hand off to n8n" playbook ─▶ POST /webhook/vyrex ─▶ n8n (02)
                                                                         │
        ┌────────────────────────────────────────────────────────────────┘
        ▼
   n8n calls back into the VYREX API:  /incidents/correlate · /alerts/dispatch · /reports
        ▲
        └── and independently, on a timer (01, 03), n8n drives the same API unattended.
```

## Endpoints the workflows use (all open on the internal network)

- `GET  /risk/ranking?limit=50` — the ranked decision queue
- `POST /incidents/correlate` — group high-risk findings into incidents
- `POST /alerts/dispatch` — route notifications to channels
- `POST /reports` `{ "type": "posture" }` — generate a report

> Air-gap note: these run entirely on the internal compose network. `make airgap-up` starts n8n on
> the sealed network, so it has no route out of the machine at all.
