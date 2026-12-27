# VYREX × n8n — the automated SOC analyst

VYREX integrates a **self-hosted [n8n](https://n8n.io)** as its automation engine, turning the
platform into an *automated SOC analyst*: VYREX detects and explains, n8n orchestrates the
response, and n8n calls back into VYREX to act — a closed loop that runs unattended, **with nothing
leaving the building**.

This is a real integration, not a mock: VYREX already POSTs to webhooks over `httpx`
([`alerts.py`](../services/api/app/routers/alerts.py), [`playbooks.py`](../services/api/app/routers/playbooks.py)),
the API is reachable on the internal network, and n8n is a first-class container in a compose overlay.

---

## The Command Center (start here)

One canvas, `deploy/n8n/workflows/00-vyrex-command-center.json`, runs the whole SOC process on live
VYREX data:

| Zone | What happens there |
|---|---|
| 1 Sense | a playbook, an alert, a 15-minute patrol, a staff report or a demo button starts a case; six readings give the picture of the site |
| 2 Understand | the investigation engine gives a verdict with evidence (one from the last day is reused); the facts are collected; a local model writes three sentences for the duty lead |
| 3 Decide | fixed rules choose the route; for a critical case the run stops until the duty lead answers an email |
| 4 Respond | one incident per case, then five teams at once: contain, fix, hunt, detect, evidence; then the result is read back from VYREX |
| 5 Report | a signed report and a short briefing go to the SOC, the managers, the chat and the console. Beside it run a morning report and a follow-up desk for late work |
| 6 Guard the guards | eight hourly checks of VYREX itself; "not known" is reported like a problem |
| 7 Ask the SOC | a chat assistant with five VYREX tools, and a webhook that answers without AI |
| Safety net | a crash is emailed to the operator; every Monday an auditor gets signed numbers and the heads of both logs |

**Set it up** (n8n and Mailpit running, model pulled with `docker exec vyrex-ollama ollama pull llama3.2:3b`):

```bash
bash deploy/n8n/setup.sh
```

**What the guard does.** AI text is shown only if every CVE, address, host name and number in it is
in the facts, and if it does not advise an update when no fixed version exists. Otherwise a plain
summary made from the facts is used. It also stops the opposite: saying that no fix exists when one
is released. "Not released" and "not known" are kept apart, because only the distribution can say the
first. The guard does not judge the meaning of a sentence, so the
emails say "AI, names and numbers checked". What was done and what comes next is never written by AI.

**What happens to a staff report.** The text is quoted to the duty lead and the SOC as "not checked"
and is never given to the AI, because anyone can write it. If VYREX has no open finding for that
host, the report is emailed to the SOC with a request to look at the machine. It is not treated as
an all-clear.

**What n8n cannot do.** It can ask VYREX to isolate a host. The request then waits for two VYREX
approvers and a signature. `deploy/n8n/tests` fails if a node is added that writes anywhere else.

### Presenting it

Before the day: open http://localhost:5678 once and create the local owner account. The canvas is
already there after `bash deploy/n8n/setup.sh`.

1. On an 8 GB laptop, free memory for the model first:

   ```bash
   docker stop vyrex-opensearch-1 vyrex-workers-1 vyrex-grafana-1 vyrex-enrichment-1    # before
   docker start vyrex-opensearch-1 vyrex-workers-1 vyrex-grafana-1 vyrex-enrichment-1   # after
   ```

   Measured on 2026-12-25 with llama3.2:3b: 14 to 20 tokens a second with OpenSearch, Grafana and
   enrichment stopped, 4 with everything running. While they are stopped, telemetry waits in the
   queue, and the "Site Health" reading truthfully says OpenSearch is not reachable.
2. Rehearse once before the audience arrives, then set the incident it opened to resolved in the
   console. The live run then takes the same case and reuses its verdict: 2 min 22 s with
   the model already loaded and 3 min 39 s without, including the approval. Without this it takes the next case, and a new investigation adds
   about four minutes.
3. Open the canvas and press Shift+1 to fit it on the screen. Say one sentence for each number.
4. In the arrow beside "Execute workflow" choose **Start Demo Run**. The nodes turn green one by one.
5. When it stops at **Ask Duty Lead**, open Mailpit (http://localhost:8025), read the email aloud and
   press "Yes, ask for isolation".
6. Show the incident, its tasks and the waiting isolation request in the VYREX console, then the
   emails with the signed report in Mailpit.
7. If someone asks about duplicates: a case that already has an open incident goes straight to
   "Already Handled", and a patrol skips it.

If the model is slow or off, the run still finishes with the plain text.

---

## Why n8n (and why self-hosted)

- VYREX's value is detection, explainable scoring, and auditable response. **Orchestration** —
  "when X, do Y, then Z, on a schedule, with branching and retries" — is exactly what n8n is for.
  Re-implementing a full workflow engine inside VYREX would be wasted effort.
- **Self-hosted only.** n8n runs as a container on the same internal network as the VYREX API.
  All telemetry / version-checks / template fetches are disabled in the compose env, and so are the
  two modules that ask `api.n8n.io` for lists at start-up (community packages, MCP registry), so the
  **air-gap guarantee holds**. Cloud n8n.io is explicitly *not* used — that would break the air gap,
  which is the product's whole reason to exist.

## Two directions, one loop

```
                    ┌──────────────────────── VYREX ────────────────────────┐
   detection  ─────▶│  findings → fusion → explainable score → playbooks     │
                    └───────┬───────────────────────────────▲────────────────┘
       "Hand off to n8n"    │ POST /webhook/vyrex            │ REST API (open on internal net)
        playbook step       ▼                                │ /incidents/correlate
                    ┌──────────────── n8n ───────────────────┤ /alerts/dispatch
                    │  workflows: triage · respond · report  ─┘ /reports · /risk/ranking
                    └────────────────────────────────────────┘
```

**1 · VYREX → n8n (trigger).** A playbook can include a `webhook` step. The seeded
**"Hand off to n8n automation"** playbook (`pb-n8n-automation`) opens a case and then POSTs the
finding to n8n's webhook (`N8N_WEBHOOK_URL`, default `http://n8n:5678/webhook/vyrex`). Any alert
channel of type `webhook` can also point at an n8n webhook node.

**2 · n8n → VYREX (act).** n8n workflows call the VYREX REST API (open on the internal network, no
token needed) to do the analyst's job: correlate findings into incidents, dispatch alerts, generate
reports, pull the ranked queue, propose containment.

## Run it

```powershell
pwsh scripts/dev.ps1 up          # the VYREX stack
pwsh scripts/dev.ps1 n8n-up      # the n8n automation engine (compose overlay)
```

Then:

1. Open **http://localhost:5678** and create the local owner account (stored in the `n8ndata` volume).
2. **Workflows → Import from File** → import the three workflows from
   [`deploy/n8n/workflows/`](../deploy/n8n/workflows/) (also mounted at `/workflows` in the container).
3. Open each and toggle **Active**. Activating `02-critical-responder` registers the webhook at
   `http://n8n:5678/webhook/vyrex` — the exact URL the VYREX playbook posts to.
4. In the VYREX console → **Playbooks**, run **"Hand off to n8n automation"** on a finding, or just
   wait 15 min for the auto-triage loop. Watch the run land in n8n's **Executions**.

`pwsh scripts/dev.ps1 n8n-down` stops it; the workflows persist in the `n8ndata` volume.

## What the bundled workflows do

| Workflow | Trigger | Automates |
|---|---|---|
| Auto-triage loop | every 15 min | pull ranking → correlate → dispatch alerts |
| Critical responder | webhook from VYREX | branch on severity → correlate → dispatch → respond |
| Daily posture report | daily 08:00 | generate posture report → notify |

See [`deploy/n8n/workflows/README.md`](../deploy/n8n/workflows/README.md) for node-level detail.

## API surface n8n uses

All open on the internal network (the console reaches them the same way via the nginx `/api` proxy):

| Method | Path | Purpose |
|---|---|---|
| GET | `/risk/ranking?limit=N` | ranked decision queue |
| GET | `/findings/{id}/explain` | SHAP explanation for decisioning |
| POST | `/incidents/correlate` | group high-risk findings into incidents |
| POST | `/alerts/dispatch` | route notifications to channels |
| POST | `/reports` `{type}` | generate posture / compliance / executive report |
| POST | `/incidents/{id}/actions` | propose containment (still two-person-approved in VYREX) |

The Command Center uses about 40 more, all listed in its nodes. Its tests check that each one exists in the API.

## Email fan-out (self-hosted, air-gap-safe)

The **Alert intake** workflow (`04-alert-intake.json`) emails every routed alert to the SOC team via
a **self-hosted [Mailpit](https://mailpit.axllent.org/)** SMTP sink that comes up with `n8n-up`:

- **Mailpit UI:** http://localhost:8025 — every message n8n sends lands here (nothing leaves the box).
- The email node *continues on error*, so the loop still works before the credential exists.

**One-time setup**: `bash deploy/n8n/setup.sh` creates this credential. By hand, in n8n →
**Credentials → New → SMTP**, name it exactly **`Mailpit SMTP`**, host **`mailpit`**, port **`1025`**,
SSL/TLS **off**, no user/pass. Save. From then on, every alert routed to n8n is emailed and visible in
Mailpit. (Swap Mailpit for a real internal mail relay or a Mattermost incoming-webhook node to fan out
to chat — same pattern, still on-prem.)

> Verified the sink works end-to-end (`smtplib → mailpit:1025` → message visible via Mailpit's API);
> the n8n email node uses it once the `Mailpit SMTP` credential above is created.

**Chat fan-out (optional).** The alert-intake workflow also has a **"Post to chat"** node that POSTs a
Mattermost/Slack/Rocket.Chat-compatible payload (`{username, text}`) to `CHAT_WEBHOOK_URL`. Set that
env (in `.env`) to a **self-hosted** chat server's *incoming webhook* URL and every routed alert lands
in your channel — still on-prem, no credential needed (incoming webhooks are URL-authed). Left blank,
the node continues on error and does nothing.

## Live execution status in the console

The console's **Operate → Automation** view shows reachability, the workflow catalogue, and the
alerts/hand-offs VYREX sent to n8n — with no key. To also show **live n8n execution status**, create an
API key in **n8n → Settings → n8n API**, put it in `.env` as `N8N_API_KEY=…`, and restart the api
(`docker compose up -d api`). The view then adds an *n8n executions* table pulled from n8n's own API.

## Safety & air-gap notes

- **Containment stays human-gated.** n8n can *propose* a containment action, but VYREX still
  enforces two-person approval + Ed25519 signing before anything executes — automation never bypasses
  the destructive-action gate. That boundary is deliberate and defensible.
- **No egress.** n8n's diagnostics, version notifications, template gallery and personalisation are
  all disabled in [`docker-compose.n8n.yml`](../docker-compose.n8n.yml). `make airgap-up` puts n8n on the
  sealed network, where it has no way out at all; its page stays open through the door.
- **Config.** `N8N_WEBHOOK_URL` (VYREX side) and `VYREX_API` (n8n side) are the only two wiring knobs.
