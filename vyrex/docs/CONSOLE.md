# The Analyst Console

**Location:** [`web/console/`](../web/console/) · **Served at:** `http://localhost:3001`
(nginx; reverse-proxies `/api` → FastAPI `:8000`, same-origin, no CORS — D-044/D-045).

An **intelligence workspace**, not a dashboard: decision-centric, explainable,
human-in-the-loop. **Charcoal + teal** design language (D-049, locked) — instrument-grade,
flat (no gradients/glows/shadows), sentence case; **color = meaning only** (teal accent on
interactive chrome only, never a status mark), and severity is encoded by **shape + label**
(never hue alone) for WCAG AA. Dependency-free — vanilla HTML/CSS/JS, all charts hand-built
in inline SVG/CSS, **zero external/network assets**, so it runs fully air-gapped. Deep-link a
finding with `#f/<id>`.

### Re-theming (one block)
Every colour is a CSS custom property in `:root` (`assets/app.css`) — no component hardcodes
a hex. Swap the palette by editing that block alone (neutrals, the single `--accent`, the
status hues, and the three `--ent-*` entity tints).

### Entity-token highlighting (the signature pattern)
`ui.js` → `entityChip(text, kind)` + `findingSummary(finding, consensus)`. The finding view
composes a **deterministic, conclusion-first summary** from structured fields (not an LLM)
and renders entities as inline tinted chips — **assets/hosts** teal (`--ent-asset-*`),
**IPs/ports/domains** amber (`--ent-net-*`), **CVEs/files/hashes** neutral mono
(`--ent-code-*`). Each chip is clickable and **pivots** (`window.pivot()` filters the Triage
queue by that entity). The same chips appear on Triage decision cards.

### Fonts
Inter / IBM Plex Sans (UI) + IBM Plex Mono (tokens) via `@font-face` with a system-stack
fallback; nothing is fetched at runtime. Drop the `.woff2` into `assets/fonts/` to activate
(see `assets/fonts/README.md`).

## Run & verify
```bash
make up                      # console comes up with the core stack
# open http://localhost:3001  (API docs: http://localhost:8000/docs)
```
- **LIVE vs DEMO:** the top-right indicator shows `LIVE /api` when the backend answers and
  `DEMO DATA` when it doesn't. The console renders fully from embedded fixtures
  (`assets/fixtures.js`) when `/api` is unreachable, then switches to live data automatically.
- **Air-gap:** no CDN/fonts/scripts/images are fetched at runtime (verify in devtools:
  zero non-same-origin requests). Fonts use the system stack.

## File structure
```
web/console/
  index.html          app shell (rail + topbar + drawer + toast mounts)
  nginx.conf          serve static + reverse-proxy /api -> api:8000
  Dockerfile          nginx:alpine, copy assets (no build step)
  assets/
    app.css           design system (§3 tokens: bg/surface/elevated/accent/severity)
    fixtures.js       embedded demo data (offline fallback; mirrors real API shapes)
    api.js            same-origin client + fixture fallback + LIVE/DEMO state
    ui.js             primitives: severity (shape+label), SHAP waterfall, consensus pips,
                      counterfactuals, provenance, two-person approval gate, ATT&CK names
    views.js          the five views + the finding-detail (hero) drawer
    charts.js         hand-built inline-SVG chart primitives (bars, stacked columns,
                      donut, ATT&CK heatmap, radial gauge, scatter, sparkline).
                      No charting library: D-044 keeps the console dependency-free,
                      and colour lives only in CSS tokens so a re-theme needs no JS.
    dashboard.js      the Command Deck wall board (isometric platform map + live
                      threat feed + 16 analytical panels + single-screen wall mode)
    app.js            router, keyboard nav, boot
```

## The Command Deck (Dashboard)

The wall board — the screen that hangs in the operations room, and the one shown at the
expo. Deliberately separate from Home: Home is a workspace, the Deck is a *display*.

**Wall mode** (button in the header, `Esc` to exit) strips the console chrome and fits the
entire board on **one screen with no scrolling** — verified at 1366×768, 1600×900,
1920×1080 and 2560×1440. Ten panels hold permanent cells; the remaining eight share one
cell and cycle every 9 s, so the board still shows everything without a scrollbar (D-060).

| Panel | Reads | Notes |
|---|---|---|
| Platform map | all of the below | Isometric, 7 tiers, estate → governance. Pillar height encodes each tool's real share. The riser into GOVERNANCE deliberately never flows: containment needs two humans. |
| Live threat feed | `GET /detections/recent` (6 s poll) | Prepends only unseen ids and flashes once. If the network is quiet the feed sits still — the honest behaviour, and the thing a fake dashboard always gets wrong. |
| Detection timeline | `GET /detections/recent` | Buckets real `observed_at` and picks hour-vs-day from the data's span. **Not** `/posture/trends`, which holds one all-zero snapshot (D-059). |
| ATT&CK coverage | `GET /attack/coverage` | Kill-chain columns; cells shaded in five discrete steps with the count printed, so it survives a colour-vision check. Outlined = corroborated by >1 tool. |
| Sensor grid | `GET /detections`, `GET /detection-rules/stats` | Per source tool: volume, KEV hits, top risk, domains. |
| Cross-tool fusion | `GET /fusion/clusters` | Independent tools converging on one observable. |
| Risk distribution | `GET /risk/ranking` | |
| Composite vs ML | `GET /risk/ranking` | Scatter against the agreement diagonal — answers "does the ML model do anything, or just reproduce the formula?" |
| Autonomous defense | `GET /defense/stats`, `/defense/policy`, `/defense/decisions`, `/defense/decoys` | Acted alone, asked people or held back; median time from the event on the host to the agent's confirmation; decoy state. The page itself also shows `/defense/health`, `/in-force`, `/drills` and `/record` (AUTONOMOUS-DEFENSE.md). |
| Compliance posture | `GET /compliance/summary` | |
| *rotating cell* | orchestrator · appliance vitals · attribution · top CVEs · response actions · trust & audit · risk model · estate | One at a time, 9 s each. |

### What wall mode adds visually (and why only there)

Wall mode is the expo/operations-room register: an ambient grid, HUD corner brackets on
every panel, a scan plane that rises through the isometric stack, halos pulsing on live
nodes, a room-wide scan pass, a staggered boot assembly and a KPI count-up on entry.

All of it is scoped to `body.wallmode`. D-049 (flat, no glows) still governs every other
route and the Deck outside wall mode, because a triage queue someone works in for six hours
and a display read at four metres for ten seconds have opposite briefs (D-062).

Three constraints keep it from becoming a screensaver:

- **Decoration never contributes layout** — every layer is `position: fixed` or a
  `pointer-events: none` pseudo-element, so the single-screen guarantee still holds.
  Verify with `tools/smoke/wall-fit.js` after any change here; an `inline-block` title tick
  and a wrapping caption each broke it once.
- **No CSS filters on moving elements** — glow is applied to static text only. The board is
  expected to run for days.
- **`prefers-reduced-motion` cancels every animation**, and the static state still reads.

And it still invents nothing: the scan sweeps the tiers in the order data actually travels,
halos pulse only on nodes that are live, and the riser into GOVERNANCE never flows.

Every figure is live. Where there is no data a panel says so rather than drawing a
plausible zero — the first question anyone competent asks at an expo is "is that real?",
and the answer has to survive them unplugging something.
## Added pages

Ask, What changed, Fix plan, Attack paths, Receipts and Sharing live in `assets/pages.js`. They show only what the API returned, and "not available" is worded differently from "none found". See [ANALYST-TOOLS.md](ANALYST-TOOLS.md).

## The five views
| View | Purpose | Key `/api` contracts |
|------|---------|----------------------|
| **Triage** (home) | Decision queue ranked by composite risk; each card = a conclusion + one action. Filters: domain, severity, source_tool, KEV-only. | `GET /risk/ranking`, `GET /assets` |
| **Finding detail** (hero) | The XAI view: big composite + ML score, **SHAP waterfall** (base → 10 factors → final), multi-tool **consensus**, ATT&CK + threat-intel, counterfactuals, evidence/provenance, the **containment gate**, and analyst feedback. | `GET /findings/{id}/explain`, `GET /findings/{id}`, `POST /findings/{id}/feedback`, `POST /actions/{id}/approve|reject` |
| **Compliance** | CIS posture as a conclusion + control list + the **hash-chained evidence** integrity badge. | `GET /compliance/{summary,results,evidence/verify}` |
| **Cases** | Incidents with SLA + a hash-chained **audit timeline** of actions. | `GET /incidents`, `GET /actions`, `GET /response/audit/verify` |
| **Sensors & Fusion** | The honest analog of an "agent roster": the real **pipeline** (feed-sync → ingest-edge → JetStream → workers → scoring → fusion) + the integrated-tool grid with live status + envelope types. | derived from `GET /risk/ranking` (`source_tool` counts, consensus), `GET /stats/summary`, `GET /version` |

## Key components
- **Disagreement queue** (Investigations) — tabs over the reports an analyst should look at,
  read from each report's `rubric_check`: the model and the rubric rules disagree, the rules'
  floor raised the verdict, a model DISMISS was withheld, or the rules' verdict rests on a
  single evidence item (ψ(I)). Counts are pending reviews; a reviewed report leaves its queue.
  The dashboard's investigations tile shows "N need an analyst". `GET /investigations?review=`
  `any|disagree|floor|withheld|single[&pending=false]` and `GET /investigations/review-counts`.
- **Orchestration graph** (Investigations) — the LangGraph run drawn in the shape it ran:
  Subject → Router → five specialists fanned out inside a labelled *parallel · deterministic
  SQL* band → Synthesis → Citations. Hand-built inline SVG (`sv()` in `ui.js`, an
  SVG-namespace sibling of `h()`); **no graph library, no CDN**, because one external script
  would end the air-gap claim.

  The motion is bound to persisted state, not to loading: a flow dot rides an edge **only**
  if that branch actually succeeded, skipped branches are dashed and inert, failed branches
  turn red, and the single pulse marks the node executing now. *The picture cannot look
  healthier than the run was* — which is the whole reason to draw an execution graph rather
  than a spinner. `prefers-reduced-motion` removes the motion with no information lost,
  since status is already carried by colour, stroke style, the node subtitle and the legend
  counts. A collapsed text listing sits underneath for screen readers and copy/paste.

  While a run is `queued`/`running` the view **polls every 3 s and stops at a terminal
  state**, cleaned up through the router's `window._viewCleanup` hook so the interval cannot
  outlive the view. Durations are humanised, so the model call reads `2m 1s` rather than
  `121367 ms`.
- **Orchestrator health strip** — in flight / queued / oldest wait / completed. Oldest-wait
  is there because the worker is serial by design: a queue depth of 1 is normal, and a depth
  of 1 that never drains is an outage. Depth alone cannot tell those apart, so only *queued
  with nothing running for 5+ minutes* takes a warning colour.
- **SHAP waterfall** — renders the model's TreeSHAP explanation on a fixed **0–100 x-domain**
  (ticks 0/25/50/75/100). Base marker → one step bar per factor (risk-raising extends right
  in amber/red, risk-lowering left in green, signed `+/−` labels) → final marker. Asserts
  `base + Σ contributions ≈ final` and prints the reconciliation line. The ten factors: CVSS,
  EPSS, KEV, asset exposure, vuln age, compliance impact, service criticality, threat-intel
  (MISP IOC), multi-tool consensus, ATT&CK context.
- **Consensus** — saturating weight (1 tool → 0.0, 2 → 0.5, 3+ → 1.0) shown as a 3-segment
  pip + a plain-language statement + the `dedup_key` + `source_tool` chips.
- **Two-person approval gate.** The finding drawer's "Response — containment" panel.
  - **Live** (the console is talking to the API; `liveContainment` in `ui.js`), this is the
    real flow and nothing in it is simulated:
    - The panel lists the host's actions from `GET /actions`, with requester, approvers and
      the server's status.
    - **Request isolation** opens a case linked to the finding (`POST /incidents`), then
      requests `network_isolate` in it (`POST /incidents/{id}/actions`).
    - **Approve** and **Reject** act as the signed-in user. The button is disabled, with the
      reason shown, for the requester, an approver who has already approved, and anyone
      not signed in.
    - The server decides regardless. A refusal (an administrator, an unexpired cooling-off,
      a missing second factor) is shown with the server's own reason.
    - After two distinct approvers, the command is signed (`approved`) and waits for the agent.
      The panel does not offer a second request while one is in flight.
    - **Audit trail** shows the action's hash-chained records and the chain's verification.
    - With API auth off (dev mode) every caller is "anonymous", so the requester can never
      approve. The panel says so rather than letting a typed name stand in, because a typed
      name was the old bypass (D-027).
  - **Storyline Mode and the static demo** keep the illustrative state machine
    (`approvalGate`), including its clearly labelled `(simulate second approver)` control.
  - Regression test: `bash tools/smoke/live-gate.sh` drives the whole flow as analyst, admin,
    approver and approver2 in a real browser, against a throwaway API and database.
  - Nothing destructive auto-executes.
- **Provenance chip** — every claim is traceable to a `source_tool`; click an evidence row to
  reveal the raw signal/record.
- **Severity indicator** — `critical` filled square · `high` filled triangle · `medium` hollow
  circle · `low/info` dash — shape **and** text label carry the meaning; color reinforces.

## Keyboard map
`/` focus search · `1`–`4` switch views (Triage/Compliance/Cases/Sensors&Fusion) ·
`j`/`k` move selection · `Enter` open selected · `Esc` close drawer / blur search.
(The hero **Finding detail** opens from a Triage row via click/`Enter` — it's a contextual
drawer over the queue, so the queue's filters/scroll are preserved underneath.)

## Honest notes (no fabrication)
- There are **no autonomous "AI agents"** in this product; "Sensors & Fusion" shows the real
  pipeline + integrated tools, not invented investigators.
- A few Sensors-&-Fusion stats (e.g. exact JetStream depth) aren't exposed by the API yet, so
  they're **derived** from available data or shown as status rather than precise gauges — no
  backend endpoints were added for the console (read-only, same-origin only).
- ATT&CK **technique names** are a small static reference map (`ui.js` `ATTACK`) — air-gap
  clean; the backend stores the technique **ID** on each finding.

## Self-hosting fonts (optional)
The console defaults to the system font stack (air-gap safe). To use Inter / IBM Plex,
drop the `.woff2` files into `assets/fonts/`, add `@font-face` rules to `app.css`, and set
`--sans`/`--mono` — nothing is ever fetched at runtime.
