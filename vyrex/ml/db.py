"""DB access for the risk engine (Postgres soc_central). Reads findings + context,
writes back risk scores, rankings and explanations. No internet.
"""
from __future__ import annotations

import logging

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

import features

log = logging.getLogger("ml.db")

# Idempotent migration: risk columns on findings + explanation/feedback tables +
# an asset criticality knob. Mirrors enrichment's schema ownership; safe to re-run.
MIGRATION = """
ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_rank       integer;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_components jsonb;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_inapplicable jsonb;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_confidence jsonb;   -- FR-RSK-07
ALTER TABLE findings ADD COLUMN IF NOT EXISTS ml_risk_score   numeric;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS model_version   text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS runtime_tier    text;   -- A2, written by enrichment
-- The score this finding had before the current scoring pass. Without it there is no
-- way to tell "rose through the threshold" from "has been above it for a week", and the
-- 180s scoring loop would re-request an investigation for the same finding forever.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS previous_risk_score numeric;
ALTER TABLE assets   ADD COLUMN IF NOT EXISTS criticality     numeric DEFAULT 0.5;

-- Columns OWNED by other services but READ by load_findings(). Ensured here so that
-- scoring does not depend on which service happened to start first.
--
-- Without this, `risk-engine train` on a fresh database dies with
--   psycopg.errors.UndefinedColumn: column "attack" does not exist
-- because `attack` and `threat_intel` are created by intel-enricher's migration, and
-- intel-enricher lives behind the `intel` profile that a core-only install never runs.
-- The risk engine is core; it must not require an optional service to have run first.
-- That ordering dependency kept the compose end-to-end smoke red from 2026-07-13.
--
-- ADD COLUMN IF NOT EXISTS is idempotent and the types match the owning services, so
-- whichever runs first wins and the other is a no-op. This does NOT claim ownership:
-- intel-enricher still populates them, and an unenriched finding simply reads NULL,
-- which the feature extractor already treats as "no intel", not as an error.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS attack         text;    -- intel-enricher
ALTER TABLE findings ADD COLUMN IF NOT EXISTS threat_intel   jsonb;   -- intel-enricher
ALTER TABLE findings ADD COLUMN IF NOT EXISTS observable_key text;    -- enrichment
ALTER TABLE findings ADD COLUMN IF NOT EXISTS exploit_pred_pct numeric; -- exploit_score.py, API

CREATE TABLE IF NOT EXISTS finding_explanations (
    finding_id     bigint PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
    ml_risk_score  numeric,
    base_value     numeric,
    shap           jsonb,
    top_factors    jsonb,
    counterfactuals jsonb,
    model_version  text,
    created_at     timestamptz DEFAULT now()
);
-- Phase F: SHAP waterfall (base -> per-factor steps -> final) for the console.
ALTER TABLE finding_explanations ADD COLUMN IF NOT EXISTS waterfall jsonb;

CREATE TABLE IF NOT EXISTS analyst_feedback (
    id            bigserial PRIMARY KEY,
    finding_id    bigint REFERENCES findings(id) ON DELETE CASCADE,
    analyst       text,
    action        text,           -- accept | dismiss | escalate | deprioritize | relabel
    label_priority numeric,       -- optional analyst-assigned 0..100 (training signal)
    comment       text,
    created_at    timestamptz DEFAULT now()
);
"""


def connect(dsn: str) -> psycopg.Connection:
    return psycopg.connect(dsn, autocommit=True, row_factory=dict_row)


def ensure_schema(pg: psycopg.Connection) -> None:
    with pg.cursor() as cur:
        cur.execute(MIGRATION)
    log.info("risk schema ready")


def load_findings(pg: psycopg.Connection) -> list[dict]:
    with pg.cursor() as cur:
        cur.execute(
            """SELECT id, asset_id, domain, rule_id, severity, cve_id, cvss_score, epss, kev,
                      first_seen, source_tool, dedup_key, observable_key, attack, threat_intel,
                      runtime_tier, triage_status, exploit_pred_pct
               FROM findings"""
        )
        return cur.fetchall()


def enqueue_investigation(pg: psycopg.Connection, event_key: str, subject_type: str,
                          subject_id: int, payload: dict) -> bool:
    """Append a request-to-investigate to the outbox. Returns True if a row was written.

    Call this INSIDE the same `with pg.transaction():` block as `write_risk`. That is the
    entire point of the outbox: the score change and the event announcing it commit
    together or not at all. Two autocommitting statements could crash in between and
    either publish an event for a score that rolled back, or lose the event for a score
    that landed — and a lost automatic trigger is invisible, which makes it the worse of
    the two.

    `ON CONFLICT DO NOTHING` on the unique `event_key` makes re-enqueueing the same
    logical crossing harmless, so a retried scoring pass cannot double-request.
    """
    with pg.cursor() as cur:
        cur.execute(
            """INSERT INTO investigation_outbox (event_key, subject_type, subject_id, payload)
               VALUES (%s, %s, %s, %s)
               ON CONFLICT (event_key) DO NOTHING
            RETURNING id""",
            (event_key, subject_type, subject_id, Jsonb(payload)),
        )
        return cur.fetchone() is not None


def load_context(pg: psycopg.Connection) -> features.Context:
    with pg.cursor() as cur:
        # Asset exposure from network findings.
        cur.execute("SELECT asset_id, count(*) AS n FROM findings WHERE domain='network' GROUP BY asset_id")
        exposure = {r["asset_id"]: min(1.0, 0.34 * r["n"]) for r in cur.fetchall()}
        # Compliance impact = fraction of graded controls that FAIL.
        cur.execute(
            """SELECT asset_id,
                      count(*) FILTER (WHERE status='fail')::float
                      / NULLIF(count(*) FILTER (WHERE status IN ('pass','fail','partial')),0) AS impact
               FROM compliance_results GROUP BY asset_id"""
        )
        compliance_impact = {r["asset_id"]: float(r["impact"]) for r in cur.fetchall() if r["impact"] is not None}
        # Asset business criticality.
        cur.execute("SELECT host_id, COALESCE(criticality,0.5) AS c FROM assets")
        criticality = {r["host_id"]: float(r["c"]) for r in cur.fetchall()}
        # CVE publish dates (for age).
        cur.execute("SELECT cve_id, published FROM nvd_cve")
        cve_published = {r["cve_id"]: r["published"] for r in cur.fetchall()}
    return features.Context(exposure, compliance_impact, criticality, cve_published)


def write_risk(pg: psycopg.Connection, finding_id: int, composite: float,
               components: dict, ml_score: float | None, model_version: str | None,
               inapplicable: dict | None = None, confidence: dict | None = None
               ) -> tuple[float | None, float | None]:
    """Write the new score; return (previous, current) so the caller can detect a crossing.

    One statement, deliberately. `previous_risk_score = risk_score` reads the row's OLD
    value (standard SQL: every right-hand side sees the pre-update row), so the shift and
    the overwrite are atomic. Reading the old score with a separate SELECT would race the
    next scoring pass and could lose an edge entirely.

    RETURNING gives back both values, so no extra round-trip is needed either. Values are
    Postgres `numeric` and arrive as Decimal; trigger.crossed() coerces to float.
    """
    with pg.cursor() as cur:
        cur.execute(
            """UPDATE findings
                  SET previous_risk_score = risk_score,
                      risk_score          = %s,
                      risk_components     = %s,
                      risk_inapplicable   = %s,
                      risk_confidence     = %s,
                      ml_risk_score       = %s,
                      model_version       = %s
                WHERE id = %s
            RETURNING previous_risk_score, risk_score""",
            (composite, Jsonb(components), Jsonb(inapplicable or {}), Jsonb(confidence or {}),
             ml_score, model_version, finding_id),
        )
        row = cur.fetchone()
    if not row:
        return (None, None)          # finding vanished mid-pass (deleted between load and write)
    return (row["previous_risk_score"], row["risk_score"])


def write_consensus(pg: psycopg.Connection, finding_id: int, consensus: dict) -> None:
    """Annotate a finding with its fusion-cluster consensus record (Phase F)."""
    with pg.cursor() as cur:
        cur.execute(
            "UPDATE findings SET consensus=%s WHERE id=%s",
            (Jsonb(consensus), finding_id),
        )


def upsert_explanation(pg: psycopg.Connection, finding_id: int, exp: dict, model_version: str | None) -> None:
    with pg.cursor() as cur:
        cur.execute(
            """INSERT INTO finding_explanations
                 (finding_id, ml_risk_score, base_value, shap, top_factors, counterfactuals, waterfall, model_version, created_at)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s, now())
               ON CONFLICT (finding_id) DO UPDATE SET
                 ml_risk_score=EXCLUDED.ml_risk_score, base_value=EXCLUDED.base_value,
                 shap=EXCLUDED.shap, top_factors=EXCLUDED.top_factors,
                 counterfactuals=EXCLUDED.counterfactuals, waterfall=EXCLUDED.waterfall,
                 model_version=EXCLUDED.model_version, created_at=now()""",
            (finding_id, exp["ml_risk_score"], exp["base_value"], Jsonb(exp["shap"]),
             Jsonb(exp["top_factors"]), Jsonb(exp["counterfactuals"]), Jsonb(exp.get("waterfall", [])),
             model_version),
        )


def recompute_ranks(pg: psycopg.Connection) -> None:
    with pg.cursor() as cur:
        cur.execute(
            """UPDATE findings f SET risk_rank = s.rnk FROM (
                   SELECT id, dense_rank() OVER (ORDER BY risk_score DESC NULLS LAST) AS rnk FROM findings
               ) s WHERE f.id = s.id"""
        )


def load_feedback(pg: psycopg.Connection) -> list[dict]:
    """Analyst-labelled findings to fold into training."""
    with pg.cursor() as cur:
        cur.execute(
            """SELECT f.id, f.asset_id, f.domain, f.rule_id, f.severity, f.cve_id,
                      f.cvss_score, f.epss, f.kev, f.first_seen,
                      f.source_tool, f.dedup_key, f.attack, f.threat_intel, af.label_priority
               FROM analyst_feedback af JOIN findings f ON f.id = af.finding_id
               WHERE af.label_priority IS NOT NULL"""
        )
        return cur.fetchall()
