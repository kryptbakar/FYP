# intel-enricher

**Built in:** Phase E · **Language:** Python · **Role:** threat-intel layer

Enriches findings/telemetry with threat intelligence and detection logic:

| Capability | Tool | Output |
|------------|------|--------|
| IOC matching | **MISP** (`ioc.py`) | matches telemetry IPs/domains vs IOCs → `source_tool=misp` findings + `findings.threat_intel` |
| ATT&CK mapping | **OpenCTI** (`attack.py`) | tags findings with the MITRE technique → `findings.attack` |
| Detection rules | **Sigma** (`sigma_eval.py`, `sigma_pipeline.py`) | 127 unmodified SigmaHQ Linux rules + 10 VYREX rules, compiled by pySigma onto agent telemetry → `source_tool=sigma` findings, one per host/rule/command line, path or peer |

These three signals (`source_tool`, `attack`, `threat_intel`, plus the `dedup_key` from
earlier phases) are exactly what the **Phase-F Fusion Engine** consumes to dedup, consensus-
weight, and explain.

## Run
```bash
make intel-enrich        # MISP IOC + Sigma + ATT&CK over the current stores
bash scripts/test-live.sh intel   # rule compilation + fixtures on a throwaway index
```
Continuous detection: `INTEL_LOOP_SEC=30 SIGMA_LOOKBACK=15m` runs a pass every 30 s over the
last 15 minutes. `SIGMA_INDEX` picks the index (default `telemetry-v1`), and `SIGMA_RULES_DIR`
picks the rule folder.

## Notes
- MISP/OpenCTI are heavy; verified offline with fixtures (`fixtures/ioc.json`, `attack.py`
  map). Live mode hits their REST APIs (PyMISP/pycti are the official clients — D-038).
- Sigma: pySigma is required, and the image build fails without it. Rules live in `rules/`;
  see `rules/README.md` for provenance and the 8 SigmaHQ rules that need fields the agent
  does not collect (D-071). A rule's `x_opensearch_query` is used only if pySigma cannot
  compile that rule.
- No internet at runtime — reads the internal MISP/OpenCTI + the log store.
