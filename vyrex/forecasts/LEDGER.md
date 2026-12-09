# VYREX sealed-envelope forecast: ledger

Each line commits to one weekly forecast BEFORE its outcome exists. The ranking file and
its metadata are hashed with SHA-256; anyone holding the files can recompute the hashes.
Rules: docs/FORECAST-PREREGISTRATION.md. A missed week is recorded as missed, never
backfilled. The model is frozen (exploit-model-v3); a new model may run beside it, never
replace it.

| Forecast date | EPSS/feed date | CVEs ranked | ranking.csv.gz SHA-256 | meta.json SHA-256 | Model SHA-256 |
|---|---|---|---|---|---|
| 2026-12-01 | 2026-12-01 | 433,536 | `0ee1435f133be1d2279e7c9620f09fb4960865f943bc3e0099f8bcf87e10cb47` | `d0aa8aa433b2e19a6d2c14dc21adac9195a13e40fe7ff37f541ec5647f01d757` | `d890fca2f0f1be12…` |
