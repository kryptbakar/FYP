# VYREX: documentation index

Every document in `docs/`, grouped by what you want to know. Start with the
[project README](../README.md); if you only read three documents, read
[VYREX-PROJECT-REPORT.md](VYREX-PROJECT-REPORT.md), [RISK-VALIDATION.md](RISK-VALIDATION.md)
and [REPRODUCE.md](REPRODUCE.md).

## Start here

| Document | What it gives you |
|---|---|
| [VYREX-PROJECT-REPORT.md](VYREX-PROJECT-REPORT.md) | What VYREX does end to end, with an honest "real vs demo" account (read its accuracy notes at the top) |
| [ARCHITECTURE.md](ARCHITECTURE.md) | The layers, the data flow, every component |
| [DEMO-SCRIPT.md](DEMO-SCRIPT.md) | The demo walk-through and viva playbook |
| [OPEN-HOUSE.md](OPEN-HOUSE.md) | VYREX City, the 3D show for visitors: how to run the stall and what to say |
| [REPRODUCE.md](REPRODUCE.md) | Every number in the project, mapped to the command that regenerates it |

## Evidence: what is measured, and how

| Document | What it gives you |
|---|---|
| [RISK-VALIDATION.md](RISK-VALIDATION.md) | Do the risk factors predict real exploitation? The non-circular KEV test, the exploitation models v2 and v3 (two held-out years), the weight sensitivity (C4) the SHAP audit (C3), and the price of the air gap (B2: recall vs update age) |
| [FORECAST-PREREGISTRATION.md](FORECAST-PREREGISTRATION.md) | B1: the sealed-envelope forecast. Frozen model hash, outcome, metrics and analysis fixed before forecast #1; the weekly ledger is `forecasts/LEDGER.md` |
| [GHOST-VULNERABILITIES.md](GHOST-VULNERABILITIES.md) | A1: CVEs still running in processes that loaded a library before it was patched; benchmark against Trivy/Grype (166 still running, 0 reported by either) |
| [NUCLEI2SURICATA.md](NUCLEI2SURICATA.md) | D2: Nuclei templates compiled into Suricata rules, each verified (fires on the attack, silent on 1.15 GB benign); 186 rules for 134 of 182 KEV CVEs with no ET Open rule |
| [BLINDSPOTS.md](BLINDSPOTS.md) | D3: likely-to-be-exploited CVEs on our hosts that no deployed rule references (ET Open, SigmaHQ, Nuclei), and the D2 queue |
| [BENCHMARK-MATCHER.md](BENCHMARK-MATCHER.md) | Vulnerability matching against Trivy and Grype on 8 real images (identical fixable results) |
| [BENCHMARKS.md](BENCHMARKS.md) | Performance: throughput, latency, API load, footprint, scoring speed, worker scaling, database restart |
| [EVALUATION-PROTOCOL.md](EVALUATION-PROTOCOL.md) | What must be true before any accuracy number is quoted; the three-system comparison |
| [VALIDATION-MATURITY.md](VALIDATION-MATURITY.md) | Each output (investigator, exploit model, risk score, matcher, fusion) on the V0–V4 validation ladder, with the evidence and what V4 still needs |
| [LABELLING-RUBRIC.md](LABELLING-RUBRIC.md) | The pre-registered rubric for the human labelling study (rubric-v2) |
| [METHODOLOGY.md](METHODOLOGY.md) | Design-science framing, requirements, and comparison with Wazuh, Elastic and Splunk |
| [TRACEABILITY-AGREED-TO.md](TRACEABILITY-AGREED-TO.md) | Every PRDS Agreed-to requirement, clause by clause: code, test, evidence and a verdict (MET / laptop scale / NOT MET / LAB / GAP), with discrepancies found |
| [VALIDATION-ATTACK-SIM.md](VALIDATION-ATTACK-SIM.md) | The attack-simulation runbook (Atomic Red Team) and `make attack-sim`; first laptop run 6/29; with a victim VM and sealed attack sets (2026-12-20) 40/45 Atomic Red Team tests detected, 2.4% false alarms |

## Security

| Document | What it gives you |
|---|---|
| [THREAT-MODEL.md](THREAT-MODEL.md) | STRIDE on VYREX itself, with controls mapped to decisions; §6: the 1 December code review and security scans (before/after, accepted risks) |
| [AIRGAP.md](AIRGAP.md) | Air-gap enforcement, the egress matrix, offline feed refresh, and how it is verified |
| [AUTONOMOUS-DEFENSE.md](AUTONOMOUS-DEFENSE.md) | What VYREX may do alone, what always needs two people, and how to prove it works today (only asks by default) |
| [REPORTED-MAIL.md](REPORTED-MAIL.md) | The address people forward suspicious e-mails to: the answers, the cases, how to connect a mailbox |
| [SLACK.md](SLACK.md) | VYREX in the SOC's Slack channel: which alert is said how loudly, how to connect it, what leaves the building |

## Components

| Document | What it gives you |
|---|---|
| [AGENT-ORCHESTRATION.md](AGENT-ORCHESTRATION.md) | The investigation engine: five SQL specialists, one local LLM, a citation validator, and its benchmark |
| [AI-ANALYST.md](AI-ANALYST.md) | The governed AI analyst: triage, investigation, and the n8n AI agent |
| [ANALYST-TOOLS.md](ANALYST-TOOLS.md) | Ask VYREX, what changed, the fix plan, the signed incident report and the rule backtest |
| [EXPOSURE-PATHS.md](EXPOSURE-PATHS.md) | A5: likely attack paths to critical hosts and the fewest fixes that cut them |
| [PROVENANCE-RECEIPTS.md](PROVENANCE-RECEIPTS.md) | D5: signed receipts for the numbers in reports, and the offline check |
| [SNEAKERNET-SHARING.md](SNEAKERNET-SHARING.md) | C4: two sites compare indicators over a USB stick without showing the rest |
| [OPTICAL-UPDATES.md](OPTICAL-UPDATES.md) | C2: feed updates carried by a screen and a camera (simulated so far) |
| [CONSOLE.md](CONSOLE.md) | The dependency-free analyst console: design system and views |
| [CONNECTORS.md](CONNECTORS.md) | The connector contract: running VYREX over the tools a site already has |
| [N8N-AUTOMATION.md](N8N-AUTOMATION.md) | The n8n automation engine: closed loop, workflows, alert fan-out |
| [../ml/README.md](../ml/README.md) | The risk engine: module map, composite score, re-ranker, exploitation model |
| [../ml/FUSION.md](../ml/FUSION.md) | The AI Fusion Engine: dedup, consensus, explanations |

## Deployment and operations

| Document | What it gives you |
|---|---|
| [PRODUCTION-DEPLOYMENT.md](PRODUCTION-DEPLOYMENT.md) | Deploying in a real organisation: hardware, network, air-gap transfer, agent rollout, day-2 operations |
| [PLAN-AFTER-LAB-RESOURCES.md](PLAN-AFTER-LAB-RESOURCES.md) | What to get for the lab, what each thing lets us measure, and the order of work |
| [LAB-DAY-CHECKLIST.md](LAB-DAY-CHECKLIST.md) | One command that runs every lab measurement, resumes after a stop and writes the results table |
| [LAB-DEPLOYMENT.md](LAB-DEPLOYMENT.md) | Running VYREX against a real endpoint in a lab |
| [../deploy/README.md](../deploy/README.md) | K3s: Helm chart, Vault, Keycloak, Velero, ArgoCD |
| [../deploy/n8n/workflows/README.md](../deploy/n8n/workflows/README.md) | The importable n8n workflows |
| [../scripts/README.md](../scripts/README.md) | The helper scripts: `make demo`, the live test runner, certificates |

## History, decisions and planning

| Document | What it gives you |
|---|---|
| [DECISIONS.md](DECISIONS.md) | The architecture decision log (D-000 to D-072), each with the alternatives considered |
| [phases/](phases/) | Per-phase build notes (phases 0–8, tool integration A–H): how each part was built and verified |
| [srs/](srs/) | The software requirements specification (IEEE-830; generated by `make_srs.py`) |
| [ROADMAP-TOP-GRADE.md](ROADMAP-TOP-GRADE.md) | Master checklist from "built a lot" to a top-graded project |
| [NAV-IA-REDESIGN-TODO.md](NAV-IA-REDESIGN-TODO.md) | Console navigation redesign to-do list |

The round-by-round progress log and the team plan live outside the repository, in the FYP
folder's `plans/` (`phase1-progress.md`, `ismail-team-plan.md`).
