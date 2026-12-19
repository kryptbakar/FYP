# intel-enricher

**Built in:** Phase E · **Language:** Python · **Role:** threat-intel layer

Enriches findings/telemetry with threat intelligence and detection logic:

| Capability | Tool | Output |
|------------|------|--------|
| IOC matching | **MISP** (`ioc.py`) | matches telemetry IPs/domains vs IOCs → `source_tool=misp` findings + `findings.threat_intel` |
| ATT&CK mapping | **OpenCTI** (`attack.py`) | tags findings with the MITRE technique → `findings.attack` |
| Detection rules | **Sigma** (`sigma_eval.py`, `sigma_pipeline.py`, `matcher.py`) | SigmaHQ Linux rules and VYREX rules on every agent event → `source_tool=sigma` findings, one per host, rule and command line, path or peer |
| Correlation | `correlate.py` | several weak signals, or many discovery programs, in one login session → one finding |

These three signals (`source_tool`, `attack`, `threat_intel`, plus the `dedup_key` from
earlier phases) are exactly what the **Phase-F Fusion Engine** consumes to dedup, consensus-
weight, and explain.

## Run
```bash
make intel-enrich        # MISP IOC + Sigma + ATT&CK over the current stores
bash scripts/test-live.sh intel   # rules, matcher and event reader (throwaway database)
```
Continuous detection: `INTEL_LOOP_SEC=30 SIGMA_LOOKBACK=15m` runs a pass every 30 s. Each pass
reads the events of the last 15 minutes that it has not matched yet from TimescaleDB, so a pass
costs only what is new and an event that arrives late is still matched. `SIGMA_RULES_DIR` picks
the rule folder. `SIGMA_TRACE=file` logs every matched event, for detection measurements.

## Notes
- MISP/OpenCTI are heavy; verified offline with fixtures (`fixtures/ioc.json`, `attack.py`
  map). Live mode hits their REST APIs (PyMISP/pycti are the official clients — D-038).
- Sigma: pySigma and RE2 are required, and the image build fails without them. Rules live in
  `rules/`; `rules/README.md` has their provenance, levels and tuning (D-071, D-074). Detection
  does not depend on OpenSearch, which serves search only.
- No internet at runtime — reads the internal MISP/OpenCTI + the log store.
