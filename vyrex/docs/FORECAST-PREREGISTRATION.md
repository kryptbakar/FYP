# Sealed-envelope forecast: pre-registration (innovation B1)

**Registered:** 1 December 2026, before forecast #1.
**Code:** `ml/forecast.py` (`make forecast-weekly`, `make forecast-reveal`). **Ledger:**
`forecasts/LEDGER.md`.

## Why

All of VYREX's exploitation results so far are backtests (docs/RISK-VALIDATION.md). However
careful a backtest is, an examiner can ask whether the test years influenced the model. A
forecast whose hash is published **before its outcome exists** cannot be questioned that way.
Every week until the defense, VYREX publishes a ranking; 90 days later anyone holding the
files can check it against what CISA actually listed.

## The frozen model

- **Model:** `ml/models/exploit-model-v3/` (9-member ensemble, trained on monthly snapshots
  up to 2026-08-01; docs/RISK-VALIDATION.md, "Model v3").
- **Model SHA-256:** `d890fca2f0f1be12d0fdbd351b7e6462079911732f73a20a4399f2f3e207fe70`
  (`python ml/forecast.py freeze`: SHA-256 over the sorted list of each file's path and
  SHA-256).
- **The frozen model is never changed or retrained during the study.** A different model
  (for example B4's hardened variant) may be added **beside** it with its own ledger column;
  it never replaces it.

## What is forecast

- **Population:** every CVE in the local NVD mirror that is **not** in CISA KEV on the
  forecast's feed date.
- **Ranking:** the frozen model's ensemble score, rank 1 = most likely. Ties are broken by
  CVE id.
- **Embedded baselines, from the same day:**
  - the EPSS score and percentile from FIRST's file of the feed date;
  - the CVSS base score from NVD.
- **The forecast files:**
  - `forecasts/<date>/ranking.csv.gz` (`rank, cve_id, model_score, model_pct, epss,
    epss_percentile, cvss`; deterministic gzip);
  - `forecasts/<date>/meta.json` (model hash, feed versions, the ranking file's SHA-256, and
    the top 25 CVEs with the signals behind them).

## Outcome

A CVE in the forecast's population is a **positive** if CISA adds it to KEV on a date `d`
with `forecast_date < d ≤ forecast_date + 90 days` (the catalogue's `dateAdded`).

A CVE added on the forecast date itself is not a positive.

## Metrics (fixed now)

Each ranker gets the same population and the same positives. For each forecast:

| Metric | Definition |
|---|---|
| **Recall @ top 1%** (primary) | Share of positives with rank ≤ ⌈0.01 × population⌉ |
| Recall @ top 0.1% | Share of positives with rank ≤ ⌈0.001 × population⌉ |
| Recall @ top 100 | Share of positives with rank ≤ 100 |
| Lead time | For positives in the model's top 1%: days from the forecast date to the KEV listing (median) |

**Ranking each baseline:**
- **EPSS and CVSS** are ranked descending.
- **Ties** share their mean rank, so a lucky order inside a tie is never credited.
- **A missing value** ranks last.

## Analysis (fixed now)

1. **Per forecast:** the metrics above for the model, EPSS and CVSS.
2. **Headline:** the mean of each metric over all forecasts whose window has closed.
3. **Test:** a two-sided exact sign test across closed forecasts, comparing the model's
   recall @ top 1% with EPSS's (forecasts with equal values excluded).
4. **Reported regardless of outcome:** every closed forecast's numbers and every positive
   with its rank under each ranker (`forecasts/REVEAL.json`).

**Interim and final reveals.** The first 90-day windows close in March 2027. An interim reveal
is planned for late April 2027 (week 21), and the final reveal for the defense, using every
forecast whose window has closed by then.

## Procedure, every week (Friday)

1. On the staging host: sync the feeds (`make forecast-weekly` runs feed-sync for KEV, EPSS,
   NVD, Exploit-DB and the GitHub PoC index, then exports).
2. Append the new line to `forecasts/LEDGER.md` (done by the script).
3. Publish the ledger line the same day:
   - commit and push it (public repository / GitHub Pages);
   - email the two hashes to the advisor.

   The email and the public commit are the timestamps. If the team agrees, publish the
   ranking files openly too (the strongest version); at minimum the hashes are public.
4. **Timestamps the team cannot set (FR-RSK-04 c, `ml/forecast_publish.py`).** On the same
   day, before 00:00 UTC, on the staging host:
   ```bash
   python ml/forecast_publish.py statement <date>              # forecasts/<date>/STATEMENT.txt
   python ml/forecast_publish.py stamp <date>                  # OpenTimestamps proof (.ots)
   python ml/forecast_publish.py tag <date> --repo <public>    # signed tag forecast-<date>
   git -C <public> push origin forecast-<date>
   ```
   - A day later, run `ots upgrade forecasts/<date>/STATEMENT.txt.ots` and commit the
     upgraded proof.
   - `python ml/forecast_publish.py audit --repo <public>` checks every forecast in the
     ledger:
     - the statement matches the ledger and the files;
     - the tag is signed, and its message is the statement;
     - the Bitcoin attestation is dated on or before the forecast date (UTC), since the
       outcome window opens the next day.
   - A commit date is set by whoever commits, so it is not used as a timestamp. The stamp
     sends only the statement's SHA-256 to the OpenTimestamps calendars.

## Integrity rules

- **A forecast is never overwritten:** the script refuses a second export for the same date.
- **No backfilling:** a missed week is logged in the ledger as missed.
- **Changed files are refused:** `reveal` scores only files whose SHA-256 still matches the
  value in `meta.json`.
- **Change control:** any change to `reveal` after forecast #1 is a recorded bug fix, listed
  at the end of this document with its date and reason.

## Known limits (stated in advance)

- **KEV is one outcome.** Exploitation that CISA does not list does not count.
- **Feed drift:** NVD and EPSS change over time; each forecast uses the feed versions recorded
  in its `meta.json`.
- **The PoC index is compiled on the day of each forecast,** so it carries no hindsight for
  that forecast.
- **The model outputs a rank, not a calibrated probability.**
- **Correlated forecasts:** about 20 weekly forecasts share most of their positives, so they
  are not independent experiments. The sign test is a summary, not a claim of 20
  independent trials.

## Change log

- 2026-12-19: publication tooling for FR-RSK-04 (c) (`ml/forecast_publish.py`, step 4 above).
  - Forecast #1 cannot meet (c). Its earliest public record in this repository is the
    commit pushed on 2026-12-09, eight days into its window, unless the advisor email was
    sent on 2026-12-01.
  - No forecast for 2026-12-04, 12-11 or 12-18 is in the ledger. Per the integrity rules,
    each is logged as missed unless it was made and sealed elsewhere (owner to confirm).

- 2026-12-01: registered.
- 2026-12-01, forecast #1, recorded as made: the online download of the GitHub PoC index
  failed ("incomplete chunked read"). feed-sync kept the previous snapshot (synced
  2026-11-30 00:28 UTC), so forecast #1's PoC features are about 1.5 days old. This is a
  hindsight-free deviation: an older index cannot leak the outcome. The sealed files are
  unchanged.
- 2026-12-01, export only (scoring and `reveal` untouched; applies from forecast #2):
  - `meta.json` records `feeds.synced_at`, each feed's last sync time;
  - the "why" list shows CVSS on its own 0–10 scale. Forecast #1's list shows it ×10
    (81.0 means 8.1); the ranking file's `cvss` column was always correct;
  - archive downloads retry up to 4 times.
