# Predicted-but-blind (innovation D3)

**The question a SOC manager actually asks:** if attackers come through this door, will we even
see them?

VYREX answers it for every open CVE finding by joining three things:
- **Exposure:** the CVE is on our hosts (`findings`).
- **Likelihood:** it is in CISA KEV, or in the exploitation forecast's top 1%
  (`exploit_pred_pct`, model v3).
- **Detection content that references the CVE:**

| Source | What it is | Counted as |
|---|---|---|
| Rule folders our sensors load (`tools/suricata/rules`, intel-enricher Sigma rules) | What actually runs here | **deployed** (only if enabled) |
| ET Open (Suricata) | `reference:cve,…` and CVE ids in `msg`; commented-out rules kept as disabled | **available**: deploy it |
| SigmaHQ | `cve.YYYY-NNNN` tags and `…/CVE-YYYY-NNNN/` rule paths | **available** |
| ProjectDiscovery nuclei-templates | one template per CVE file name | **probe-only**: it tests for the flaw, it does not detect an attack. This is D2's queue |
| none of the above | | **blind** |

The console's detection-rules catalogue is not counted, because no sensor evaluates it
(DECISIONS D-066).

## How to run it

```bash
docker compose --profile feeds run --rm feed-sync --feeds detections   # online; cached for the gap
docker compose --profile feeds run --rm feed-sync --feeds detections --from-cache   # air-gapped
curl -s localhost:8000/blindspots | jq .summary         # or Console → Investigate → Blind spots
curl -s localhost:8000/blindspots/d2-queue               # input to the D2 compiler
```

In `--seed` mode, `fixtures/detections_seed.json` holds the real upstream rows for the demo
corpus's CVEs only (160 rows, snapshot of 2026-12-01).

## Result on the demo estate (2026-12-01)

**Of the 20 CVEs on our hosts most likely to be exploited next** (9 in KEV, 11 in the forecast's
top 1%), **none has a rule referencing it in any deployed sensor.**

| Coverage | Likely CVEs | All 302 open CVEs |
|---|---|---|
| deployed | 0 | 0 |
| rule available upstream (ET Open / SigmaHQ) | 8 | 10 |
| probe only (D2 queue) | 2 | 2 |
| nothing references it | 10 | 290 |

Three things follow from these numbers:
- **8 likely CVEs could be covered today** by deploying rules that already exist. Examples:
  - Log4Shell CVE-2021-44228: ET sid 2034647 and others;
  - Spring4Shell CVE-2022-22965;
  - MOVEit CVE-2023-34362;
  - the xz backdoor CVE-2024-3094: a SigmaHQ rule.
- **Two have only a probe:** Looney Tunables CVE-2023-4911 and CVE-2023-6246. These are what
  D2 will compile into Suricata rules.
- **Most findings are package CVEs** (kernel, OpenSSL, zlib). Network and log rules rarely
  name them; 290 of 302 have no content at all. That is the honest picture of rule-based
  detection, not a defect in the join.

**Across all of CISA KEV** (1,810 CVEs on 2026-12-01):
- 615 (34%) have an enabled ET Open or SigmaHQ rule;
- 182 (10.1%) have a Nuclei template but no rule. This is the baseline for D2's headline.

Feed sizes: ET Open references 3,101 CVEs (2,558 with an enabled rule), SigmaHQ 152, Nuclei
4,922.

## Honest limits

- **Rule metadata is incomplete.** A rule that names no CVE may still catch the attack. The
  claim is "no rule referencing this CVE", never "undetectable".
- **A deployed rule is not a tested rule.** Whether it fires on a real exploit is D2's
  replay harness.
- **Suricata cannot see inside TLS** unless traffic is decrypted first.
