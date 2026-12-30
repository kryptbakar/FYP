"""Incident-management + active-response schema, ensured at API startup.

The API owns this slice of the schema (enrichment owns findings/compliance,
risk-engine owns explanations). All idempotent.
"""
from __future__ import annotations

import logging
import time
from contextlib import contextmanager

import psycopg

from . import sharing, timed
from .config import settings
from .analyst import DDL as ANALYST_DDL
from .selfcheck import DDL as SELF_CHECK_DDL
from .duty import DDL as DUTY_DDL
from .slack import DDL as SLACK_DDL
from .mailbox import DDL as MAILBOX_DDL

log = logging.getLogger("api.schema")

DDL = """
CREATE TABLE IF NOT EXISTS incidents (
    id          bigserial PRIMARY KEY,
    title       text NOT NULL,
    description text,
    severity    text DEFAULT 'medium',
    status      text DEFAULT 'open',        -- open | in_progress | resolved | closed
    assignee    text,
    created_by  text,
    sla_due     timestamptz,
    created_at  timestamptz DEFAULT now(),
    updated_at  timestamptz DEFAULT now(),
    resolved_at timestamptz
);

CREATE TABLE IF NOT EXISTS incident_findings (
    incident_id bigint REFERENCES incidents(id) ON DELETE CASCADE,
    finding_id  bigint,
    linked_at   timestamptz DEFAULT now(),
    PRIMARY KEY (incident_id, finding_id)
);

CREATE TABLE IF NOT EXISTS response_actions (
    id            bigserial PRIMARY KEY,
    incident_id   bigint REFERENCES incidents(id) ON DELETE SET NULL,
    agent_id      text NOT NULL,
    action_type   text NOT NULL,            -- process_kill | network_isolate | file_quarantine | user_disable
    params        jsonb DEFAULT '{}',
    status        text DEFAULT 'pending_approval',
    -- pending_approval -> approved -> dispatched -> completed | failed ; or rejected
    requested_by  text NOT NULL,
    approvals     jsonb DEFAULT '[]',        -- [{approver, at}]
    rejected_by   text,
    nonce         text,
    signed_payload text,                     -- exact canonical bytes the agent verifies
    signature     text,                      -- base64 Ed25519 signature
    signing_pubkey text,
    result        jsonb,
    created_at    timestamptz DEFAULT now(),
    approved_at   timestamptz,
    dispatched_at timestamptz,
    completed_at  timestamptz
);
CREATE INDEX IF NOT EXISTS response_actions_agent ON response_actions (agent_id, status);
-- NFR-SEC-05: each agent's clock skew (agent minus server), measured on every poll.
CREATE TABLE IF NOT EXISTS agent_clock (
    agent_id text PRIMARY KEY,
    skew_s   double precision NOT NULL,
    flagged  boolean NOT NULL DEFAULT false,
    seen_at  timestamptz DEFAULT now()
);
-- FR-RSP-07: why an action left the lifecycle without running (expired after N hours).
ALTER TABLE response_actions ADD COLUMN IF NOT EXISTS closed_reason text;
ALTER TABLE response_actions ADD COLUMN IF NOT EXISTS closed_at timestamptz;

-- Append-only, hash-chained audit of every action lifecycle event (D-026).
CREATE TABLE IF NOT EXISTS action_audit (
    seq        bigserial PRIMARY KEY,
    action_id  bigint,
    event      text NOT NULL,               -- requested|approved|rejected|signed|dispatched|completed|failed|verify_failed
    actor      text,
    record     jsonb NOT NULL,              -- exact content that is hashed
    prev_hash  text NOT NULL,
    hash       text NOT NULL,
    created_at timestamptz DEFAULT now()
);
-- Review fix D1.6: which hash construction a record uses (legacy rows stay 'sha256'), and
-- the table is append-only IN THE DATABASE — editing a past record used to simply work.
ALTER TABLE action_audit ADD COLUMN IF NOT EXISTS alg text DEFAULT 'sha256';
-- A chain has exactly one successor per record: a second row with the same parent is a fork.
-- Wrapped so a database that ALREADY holds a fork still boots (verify() reports the fork)
-- instead of the whole schema batch failing on the index.
DO $$ BEGIN
    CREATE UNIQUE INDEX IF NOT EXISTS action_audit_one_child ON action_audit (prev_hash);
EXCEPTION WHEN unique_violation THEN
    RAISE WARNING 'action_audit already contains a fork: unique-parent index not created';
END $$;
CREATE OR REPLACE FUNCTION vyrex_audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'action_audit is append-only: % is not allowed', TG_OP;
END $$;
DROP TRIGGER IF EXISTS action_audit_append_only ON action_audit;
CREATE TRIGGER action_audit_append_only BEFORE UPDATE OR DELETE ON action_audit
    FOR EACH ROW EXECUTE FUNCTION vyrex_audit_append_only();
DROP TRIGGER IF EXISTS action_audit_no_truncate ON action_audit;
CREATE TRIGGER action_audit_no_truncate BEFORE TRUNCATE ON action_audit
    FOR EACH STATEMENT EXECUTE FUNCTION vyrex_audit_append_only();

-- The compliance evidence chain is owned by enrichment (services/enrichment/db.py), but the
-- API's verify reads its alg column, so make sure it exists whichever service starts first.
ALTER TABLE IF EXISTS compliance_evidence ADD COLUMN IF NOT EXISTS alg text DEFAULT 'sha256';

-- Notifications / alerting: rule-driven alerts an analyst should see (critical detections,
-- SLA breaches). Generated from the live findings/incidents on demand (no extra worker).
CREATE TABLE IF NOT EXISTS notifications (
    id           bigserial PRIMARY KEY,
    dedup_key    text UNIQUE,                -- so re-runs don't duplicate the same alert
    kind         text NOT NULL,             -- critical_finding | sla_breach | system
    severity     text DEFAULT 'info',
    title        text NOT NULL,
    body         text,
    ref_type     text,                      -- finding | incident
    ref_id       text,
    acknowledged bool DEFAULT false,
    created_at   timestamptz DEFAULT now()
);
CREATE INDEX IF NOT EXISTS notifications_ack ON notifications (acknowledged, created_at DESC);

-- Access audit: who viewed/changed what (distinct from the action hash-chain, which is
-- about destructive response actions). Closes the "audit access, not just actions" gap.
CREATE TABLE IF NOT EXISTS access_audit (
    seq        bigserial PRIMARY KEY,
    actor      text,
    role       text,
    tenant     text,
    method     text,
    path       text,
    status     int,
    created_at timestamptz DEFAULT now()
);
CREATE INDEX IF NOT EXISTS access_audit_time ON access_audit (created_at DESC);

-- Multi-tenancy foundation (modelled, non-breaking): every record defaults to the
-- 'default' org; reads scope by the X-Tenant context when provided. Full enforcement
-- across enrichment-owned tables is the documented next step.
CREATE TABLE IF NOT EXISTS tenants (
    id          text PRIMARY KEY,
    name        text NOT NULL,
    created_at  timestamptz DEFAULT now()
);
INSERT INTO tenants (id, name) VALUES ('default', 'Default organization')
    ON CONFLICT (id) DO NOTHING;
ALTER TABLE incidents     ADD COLUMN IF NOT EXISTS tenant text DEFAULT 'default';
ALTER TABLE notifications ADD COLUMN IF NOT EXISTS tenant text DEFAULT 'default';

-- Alert correlation (agentic-soc-platform pattern): a deterministic correlation key groups
-- related findings (same asset + technique, same time bucket) into one auto-created incident.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS correlation_uid text;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS auto_created boolean DEFAULT false;
CREATE UNIQUE INDEX IF NOT EXISTS incidents_correlation_uid ON incidents (correlation_uid)
    WHERE correlation_uid IS NOT NULL;

-- Case work (TheHive pattern): tasks/checklists + observables (IOCs) attached to an incident.
CREATE TABLE IF NOT EXISTS case_tasks (
    id           bigserial PRIMARY KEY,
    incident_id  bigint REFERENCES incidents(id) ON DELETE CASCADE,
    title        text NOT NULL,
    status       text DEFAULT 'todo',       -- todo | in_progress | done
    assignee     text,
    created_at   timestamptz DEFAULT now(),
    completed_at timestamptz
);
CREATE INDEX IF NOT EXISTS case_tasks_incident ON case_tasks (incident_id);

CREATE TABLE IF NOT EXISTS case_observables (
    id           bigserial PRIMARY KEY,
    incident_id  bigint REFERENCES incidents(id) ON DELETE CASCADE,
    type         text NOT NULL,             -- ip | domain | url | hash | cve | host
    value        text NOT NULL,
    is_ioc       boolean DEFAULT false,
    tlp          text DEFAULT 'amber',
    note         text,
    added_at     timestamptz DEFAULT now(),
    UNIQUE (incident_id, type, value)
);

-- IOC sightings (MISP pattern): record where/when an indicator was actually observed.
CREATE TABLE IF NOT EXISTS ioc_sightings (
    id         bigserial PRIMARY KEY,
    indicator  text NOT NULL,
    type       text,
    finding_id bigint,
    asset_id   text,
    source     text,
    seen_at    timestamptz DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ioc_sightings_indicator ON ioc_sightings (indicator, seen_at DESC);

-- SOAR playbooks (n8n/Shuffle pattern): a named sequence of containment-safe actions, with
-- an audit of every run. Actions are local-only (notify / open_incident / propose_containment)
-- so automation stays air-gap clean and analyst-controlled.
CREATE TABLE IF NOT EXISTS playbooks (
    id          text PRIMARY KEY,
    name        text NOT NULL,
    description text,
    trigger     text DEFAULT 'manual',      -- manual | critical_finding | sla_breach
    actions     jsonb DEFAULT '[]',         -- [{type, params}]
    enabled     boolean DEFAULT true,
    created_at  timestamptz DEFAULT now()
);
CREATE TABLE IF NOT EXISTS playbook_runs (
    id           bigserial PRIMARY KEY,
    playbook_id  text REFERENCES playbooks(id) ON DELETE CASCADE,
    trigger_ref  text,                       -- e.g. finding:10 / incident:3 / manual
    status       text DEFAULT 'completed',   -- completed | failed
    steps        jsonb DEFAULT '[]',         -- per-action result
    run_by       text,
    created_at   timestamptz DEFAULT now()
);

-- Local users + sessions for the console login gate (complements the K3s SSO path). Real
-- pbkdf2 password hashing; sessions are opaque bearer tokens. Seeded by auth.seed_users().
CREATE TABLE IF NOT EXISTS users (
    username      text PRIMARY KEY,
    password_hash text NOT NULL,
    salt          text NOT NULL,
    role          text DEFAULT 'viewer',   -- admin | analyst | viewer
    created_at    timestamptz DEFAULT now()
);
CREATE TABLE IF NOT EXISTS sessions (
    token      text PRIMARY KEY,
    username   text,
    role       text,
    created_at timestamptz DEFAULT now()
);
-- Sessions expire (review fix D1.4); they used to live forever. Rows from before this
-- column have NULL and are treated as expired by every lookup (`expires_at > now()`).
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS expires_at timestamptz;
CREATE INDEX IF NOT EXISTS sessions_user ON sessions (username);
-- FR-SEC-06 (a): sessions are stored as SHA-256 hex digests (64 characters). Rows from
-- before hold the raw bearer token itself (43 characters): delete them, so no presentable
-- token stays in the table. Their users simply sign in again.
DELETE FROM sessions WHERE token !~ '^[0-9a-f]{64}$';

-- FR-SEC-05: separation of approval and administration.
-- When the user's CURRENT role was granted. NULL = before this control existed (counts as
-- long held). A new approver role does not count towards a quorum for 24 h.
ALTER TABLE users ADD COLUMN IF NOT EXISTS role_granted_at timestamptz;
-- FR-SEC-04: TOTP second factor (app/mfa.py). The secret is sealed with MFA_KEY.
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret text;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enabled boolean DEFAULT false;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last_step bigint;
-- A second factor being set up. The one in use stays in force until the new one has proved itself.
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_pending text;
-- Somebody who left: no sign-in, no session. The name stays, because the audit log refers to it.
ALTER TABLE users ADD COLUMN IF NOT EXISTS disabled_at timestamptz;
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login_at timestamptz;
-- Whether the session was opened with a second factor; approvals need it when enforced.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS mfa boolean DEFAULT false;
-- Every role change goes through a request that two administrators other than the
-- requester and the target approve.
CREATE TABLE IF NOT EXISTS role_grants (
    id            bigserial PRIMARY KEY,
    username      text NOT NULL,
    role          text NOT NULL,
    requested_by  text NOT NULL,
    reason        text,
    approvals     jsonb DEFAULT '[]',
    status        text DEFAULT 'pending',   -- pending -> granted | rejected
    rejected_by   text,
    created_at    timestamptz DEFAULT now(),
    granted_at    timestamptz
);
-- Identity-provider principals (header identity) have no users row: the first time one is
-- seen holding the approver role starts its cooling-off period.
CREATE TABLE IF NOT EXISTS idp_role_seen (
    username   text NOT NULL,
    role       text NOT NULL,
    first_seen timestamptz DEFAULT now(),
    PRIMARY KEY (username, role)
);

-- Alerting: notification channels (webhook/email/slack), routing rules, and a delivery log.
-- Closes the "alerts exist in-app but never leave the building" gap. Webhook delivery is real
-- (an internal POST, air-gap-friendly); email/slack are recorded as queued until a transport
-- is wired at the site.
CREATE TABLE IF NOT EXISTS alert_channels (
    id         bigserial PRIMARY KEY,
    name       text NOT NULL,
    type       text DEFAULT 'webhook',     -- webhook | email | slack
    target     text NOT NULL,              -- URL / email / slack webhook
    enabled    boolean DEFAULT true,
    created_at timestamptz DEFAULT now()
);
CREATE TABLE IF NOT EXISTS alert_rules (
    id           bigserial PRIMARY KEY,
    name         text NOT NULL,
    min_severity text DEFAULT 'high',       -- critical | high | medium
    kind         text,                      -- critical_finding | sla_breach | any
    channel_id   bigint REFERENCES alert_channels(id) ON DELETE CASCADE,
    enabled      boolean DEFAULT true,
    created_at   timestamptz DEFAULT now()
);
CREATE TABLE IF NOT EXISTS alert_deliveries (
    id           bigserial PRIMARY KEY,
    channel_id   bigint,
    channel_name text,
    subject      text,
    status       text,                      -- delivered | failed | queued
    detail       text,
    created_at   timestamptz DEFAULT now()
);
CREATE INDEX IF NOT EXISTS alert_deliveries_time ON alert_deliveries (created_at DESC);

-- Agentic AI analyst runs (air-gapped LLM triage). Records the model, shift summary, and per-finding
-- decisions+reasoning so the console can show the agent's work. Governed: the agent only proposes.
CREATE TABLE IF NOT EXISTS agent_runs (
    id          bigserial PRIMARY KEY,
    kind        text DEFAULT 'triage',      -- triage | investigation
    model       text,
    summary     text,
    considered  int DEFAULT 0,
    escalated   int DEFAULT 0,
    ref_id      text,                        -- incident id for investigations
    decisions   jsonb,                       -- triage decisions OR investigation result
    created_at  timestamptz DEFAULT now()
);
ALTER TABLE agent_runs ADD COLUMN IF NOT EXISTS kind text DEFAULT 'triage';
ALTER TABLE agent_runs ADD COLUMN IF NOT EXISTS ref_id text;
CREATE INDEX IF NOT EXISTS agent_runs_time ON agent_runs (created_at DESC);

-- ===================================================================================
-- Investigation orchestrator (durable, evidence-grounded LangGraph investigations).
--
-- Supersedes agent_runs, which stores a whole run as one opaque jsonb blob with no
-- per-step trace, no evidence, no citations, no status and no way to resume. These five
-- tables split that into: the run, what each node did, the frozen facts it used, the
-- verdict, and the outbox that makes automatic triggering exactly-once.
--
-- agent_runs is NOT dropped: /agent/triage and /agent/investigate stay as compatibility
-- wrappers until the console and the n8n workflow have migrated.
-- ===================================================================================
CREATE TABLE IF NOT EXISTS investigations (
    id             bigserial PRIMARY KEY,
    investigation_id text NOT NULL UNIQUE,     -- external id (uuid); what the API exposes
    subject_type   text NOT NULL,              -- finding | incident
    subject_id     bigint NOT NULL,
    trigger_type   text NOT NULL DEFAULT 'manual',   -- manual | automatic
    status         text NOT NULL DEFAULT 'queued',   -- queued|running|completed|partial|failed|cancelled
    -- Why this run exists, frozen at request time. The score moves on; without the
    -- snapshot an automatic trigger becomes unexplainable after the next scoring pass.
    trigger_score_snapshot numeric,
    trigger_policy_version text,
    -- Idempotency: the same logical request must not create a second run. Set from the
    -- outbox event key for automatic runs, or a client-supplied key for manual ones.
    idempotency_key text UNIQUE,
    requested_by   text,
    graph_version  text,
    prompt_version text,
    model_name     text,
    model_digest   text,
    contract_version text,
    error          text,
    started_at     timestamptz,
    finished_at    timestamptz,
    duration_ms    integer,
    created_at     timestamptz DEFAULT now()
);
CREATE INDEX IF NOT EXISTS investigations_subject ON investigations (subject_type, subject_id);
CREATE INDEX IF NOT EXISTS investigations_time ON investigations (created_at DESC);
-- At most ONE active run per subject per policy. Partial index so completed runs don't
-- block a later re-investigation of the same finding.
CREATE UNIQUE INDEX IF NOT EXISTS investigations_one_active
    ON investigations (subject_type, subject_id, COALESCE(trigger_policy_version, ''))
    WHERE status IN ('queued', 'running');

-- One row per graph node execution. This is what the console's execution graph renders,
-- and what makes "the historical branch found nothing" distinguishable from "the
-- historical branch crashed" — a distinction a single result blob destroys.
CREATE TABLE IF NOT EXISTS investigation_steps (
    id             bigserial PRIMARY KEY,
    investigation_id text NOT NULL REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    node           text NOT NULL,
    attempt        int DEFAULT 1,
    status         text NOT NULL DEFAULT 'queued',  -- queued|running|succeeded|skipped|failed
    reason         text,                    -- why skipped / why failed (analyst-facing)
    input          jsonb,
    output         jsonb,
    evidence_ids   jsonb,                   -- citation ids this node contributed
    tool_calls     jsonb,                   -- what it queried; NOT hidden chain-of-thought
    duration_ms    integer,
    started_at     timestamptz,
    finished_at    timestamptz,
    created_at     timestamptz DEFAULT now()
);
CREATE INDEX IF NOT EXISTS investigation_steps_inv ON investigation_steps (investigation_id);
CREATE UNIQUE INDEX IF NOT EXISTS investigation_steps_node_attempt
    ON investigation_steps (investigation_id, node, attempt);

-- Frozen, addressable facts. Evidence is a SNAPSHOT, not a pointer: a report must stay
-- readable after the underlying finding is rescored, retriaged or deleted, so the payload
-- is copied in and hashed rather than re-read at render time.
CREATE TABLE IF NOT EXISTS investigation_evidence (
    id             bigserial PRIMARY KEY,
    investigation_id text NOT NULL REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    citation_id    text NOT NULL,           -- stable within one investigation, e.g. 'E3'
    source_type    text NOT NULL,
    source_reference text,                  -- provenance only, e.g. 'findings:12'
    structured_payload jsonb NOT NULL,
    content_hash   text NOT NULL,           -- sha256 of the canonical payload
    source_tool    text,
    tlp            text DEFAULT 'TLP:AMBER',
    observed_at    timestamptz,
    collected_at   timestamptz DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS investigation_evidence_cid
    ON investigation_evidence (investigation_id, citation_id);

-- The analyst-facing verdict. One current report per investigation; analyst review is
-- recorded here so accept/override becomes training signal later.
CREATE TABLE IF NOT EXISTS triage_reports (
    id             bigserial PRIMARY KEY,
    investigation_id text NOT NULL REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    recommended_severity text,
    recommended_disposition text,           -- ESCALATE|MONITOR|DISMISS|INSUFFICIENT_EVIDENCE
    confidence     numeric,                 -- DERIVED from evidence coverage, never model self-report
    summary        text,
    rationale_claims jsonb,                 -- [{text, citation_ids[]}]
    recommended_next_steps jsonb,
    missing_evidence jsonb,
    completeness   text DEFAULT 'complete', -- complete | partial
    unresolved_citations jsonb,             -- ids the model cited that no evidence provides
    graph_version  text,
    prompt_version text,
    model_name     text,
    model_digest   text,
    contract_version text,
    analyst_action text,                    -- accept | reject | override
    analyst_note   text,
    analyst_severity text,                  -- what the analyst said instead, if overridden
    analyst_disposition text,
    reviewed_by    text,
    reviewed_at    timestamptz,
    created_at     timestamptz DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS triage_reports_inv ON triage_reports (investigation_id);
-- Hybrid adjudication (orchestrator graph.guard_rubric): the rubric rules' verdict, the rule,
-- its evidence ids, whether the model agreed, and whether the escalation floor raised it.
ALTER TABLE triage_reports ADD COLUMN IF NOT EXISTS rubric_check jsonb;
-- FR-INV-05: which claims were proven by re-execution, rejected, or left unproven.
ALTER TABLE triage_reports ADD COLUMN IF NOT EXISTS proof jsonb;
-- Facts and next steps written by code from the evidence (orchestrator/brief.py), not by the model.
ALTER TABLE triage_reports ADD COLUMN IF NOT EXISTS brief jsonb;

-- Transactional outbox. The risk engine writes the score change and the request to
-- investigate in ONE transaction, so an event can never announce work that rolled back,
-- and work can never commit without its event. A relay publishes unsent rows to
-- JetStream and marks them sent; `event_key` makes redelivery harmless.
CREATE TABLE IF NOT EXISTS investigation_outbox (
    id             bigserial PRIMARY KEY,
    event_key      text NOT NULL UNIQUE,    -- dedup: subject+policy+crossing identity
    subject_type   text NOT NULL,
    subject_id     bigint NOT NULL,
    trigger_type   text NOT NULL DEFAULT 'automatic',
    payload        jsonb NOT NULL,
    status         text NOT NULL DEFAULT 'pending',  -- pending | sent | failed
    attempts       int DEFAULT 0,
    last_error     text,
    created_at     timestamptz DEFAULT now(),
    sent_at        timestamptz
);
-- The relay's hot path: "give me the pending ones, oldest first".
CREATE INDEX IF NOT EXISTS investigation_outbox_pending
    ON investigation_outbox (created_at) WHERE status = 'pending';

-- Seed an n8n automation alert channel + a routing rule, so dispatched alerts also flow into
-- the n8n automation engine (not just playbook hand-offs). Idempotent (guarded by target/name).
INSERT INTO alert_channels (name, type, target)
  SELECT 'n8n automation', 'webhook', 'http://n8n:5678/webhook/vyrex-alert'
  WHERE NOT EXISTS (SELECT 1 FROM alert_channels WHERE target = 'http://n8n:5678/webhook/vyrex-alert');
INSERT INTO alert_rules (name, min_severity, kind, channel_id)
  SELECT 'Route high/critical to n8n', 'high', 'any', c.id
  FROM alert_channels c
  WHERE c.target = 'http://n8n:5678/webhook/vyrex-alert'
    AND NOT EXISTS (SELECT 1 FROM alert_rules WHERE name = 'Route high/critical to n8n');

-- Detection rules (Sigma/Suricata/YARA/domain) as manageable content: enable/tune/track
-- hits, not just a read-only catalog. The detections-as-content surface every SIEM has.
CREATE TABLE IF NOT EXISTS detection_rules (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    source      text DEFAULT 'sigma',     -- sigma | suricata | yara | domain
    technique   text,                     -- ATT&CK technique id
    severity    text DEFAULT 'medium',
    logic       text,                     -- query / condition / signature
    enabled     boolean DEFAULT true,
    hits        int DEFAULT 0,
    created_by  text,
    created_at  timestamptz DEFAULT now()
);
-- This list used to be seeded with five examples and invented hit counts (14, 6, 3, 8, 2), and no
-- program ever read it. The examples go; a rule somebody wrote (created_by) stays.
DELETE FROM detection_rules WHERE created_by IS NULL AND name IN (
  'C2 beacon to non-standard port (tcp/4444)', 'Looney Tunables local privilege escalation',
  'Reverse shell spawned (bash -i /dev/tcp)', 'auditd not running (tamper-evident logging off)',
  'Apache Log4Shell JNDI exploit attempt');
-- What the detection worker says about each rule: waiting | running | cannot run, and why.
ALTER TABLE detection_rules ADD COLUMN IF NOT EXISTS state text NOT NULL DEFAULT 'waiting';
ALTER TABLE detection_rules ADD COLUMN IF NOT EXISTS state_why text;
ALTER TABLE detection_rules ADD COLUMN IF NOT EXISTS checked_at timestamptz;
ALTER TABLE detection_rules ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE detection_rules ADD COLUMN IF NOT EXISTS sigma text;          -- the full rule, as the worker compiles it
-- Rules written before this column existed were free text that no program ever read.
UPDATE detection_rules SET state = 'cannot run', state_why = 'written before rules were checked; write it again'
 WHERE sigma IS NULL AND state = 'waiting';
-- A shipped rule this site switched off or gave another level. The rule files themselves never change.
CREATE TABLE IF NOT EXISTS rule_overrides (
    file       text PRIMARY KEY,
    enabled    boolean NOT NULL DEFAULT true,
    level      text,
    reason     text,
    changed_by text,
    changed_at timestamptz NOT NULL DEFAULT now()
);
-- Addresses, domains and hashes this site watches for, beside the ones the threat feed brings.
CREATE TABLE IF NOT EXISTS watchlist (
    value      text PRIMARY KEY,
    type       text NOT NULL,                 -- ip | domain | hash
    severity   text NOT NULL DEFAULT 'high',
    reason     text,
    enabled    boolean NOT NULL DEFAULT true,
    expires_at timestamptz,
    added_by   text,
    added_at   timestamptz NOT NULL DEFAULT now()
);

-- Scanner reports handed in (Trivy JSON, Nuclei JSON lines); enrichment turns each into findings.
CREATE TABLE IF NOT EXISTS scan_imports (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tool        text NOT NULL,                       -- trivy | nuclei
    asset_id    text NOT NULL,                       -- the machine it is about, unless a result names another
    report      jsonb,                               -- emptied once it is read
    complete    boolean NOT NULL DEFAULT false,      -- the scan covered everything: what it no longer names is gone
    status      text NOT NULL DEFAULT 'waiting',     -- waiting | done | failed
    found       integer,
    closed      integer,
    hosts       text[],
    note        text,
    uploaded_by text,
    uploaded_at timestamptz NOT NULL DEFAULT now(),
    done_at     timestamptz
);
CREATE INDEX IF NOT EXISTS scan_imports_waiting ON scan_imports (id) WHERE status = 'waiting';

-- Generated reports (posture / compliance / executive) — point-in-time snapshots an analyst
-- or stakeholder can export. Content is a self-contained jsonb so a report is reproducible.
CREATE TABLE IF NOT EXISTS reports (
    id           bigserial PRIMARY KEY,
    type         text NOT NULL,            -- posture | compliance | executive
    title        text NOT NULL,
    content      jsonb NOT NULL,
    generated_by text,
    created_at   timestamptz DEFAULT now()
);
CREATE INDEX IF NOT EXISTS reports_created ON reports (created_at DESC);

-- Daily posture snapshots — so the platform can show real trends, not a single point.
CREATE TABLE IF NOT EXISTS posture_snapshots (
    snap_date    date PRIMARY KEY,
    open_findings int, kev int, critical int, high int,
    exploit_available int, avg_risk numeric, compliance_pct numeric,
    created_at   timestamptz DEFAULT now()
);

-- Live hunting (Velociraptor pattern): an analyst defines a read-only artifact to collect
-- across the fleet; agents poll, collect, and return rows. Collection-only (never executes
-- destructive actions), so it needs no two-person gate — but is still agent-token auth'd.
-- Per-agent credentials for the command/hunt channel (app/agent_auth.py). Only a digest
-- of the token is kept. A row with revoked_at set still counts as "enrolled", so revoking
-- an agent does not hand it back to the shared fleet token.
CREATE TABLE IF NOT EXISTS agent_credentials (
    agent_id     text PRIMARY KEY,
    token_sha256 text NOT NULL UNIQUE,
    created_by   text,
    created_at   timestamptz DEFAULT now(),
    revoked_at   timestamptz
);

CREATE TABLE IF NOT EXISTS hunts (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL,
    artifact    text NOT NULL,            -- processes | listening_ports | file_search | osquery
    query       text,                     -- osquery SQL, or a file glob, depending on artifact
    target      text DEFAULT 'all',       -- 'all' or a specific agent/host id
    status      text DEFAULT 'queued',    -- queued | collecting | completed
    created_by  text,
    created_at  timestamptz DEFAULT now()
);
CREATE TABLE IF NOT EXISTS hunt_results (
    id           bigserial PRIMARY KEY,
    hunt_id      bigint REFERENCES hunts(id) ON DELETE CASCADE,
    agent_id     text,
    asset_id     text,
    rows         jsonb,
    row_count    int,
    collected_at timestamptz DEFAULT now()
);
CREATE INDEX IF NOT EXISTS hunt_results_hunt ON hunt_results (hunt_id);
-- the host an enrolled agent files hunt results for (bound at enrolment or on first use)
ALTER TABLE agent_credentials ADD COLUMN IF NOT EXISTS host_id text;

-- Seed three default playbooks (idempotent).
INSERT INTO playbooks (id, name, description, trigger, actions) VALUES
  ('pb-critical-triage', 'Critical finding fast-triage',
   'On a critical finding: raise an alert, open a case, and propose host containment for approval.',
   'critical_finding',
   '[{"type":"notify","params":{"severity":"critical"}},{"type":"open_incident","params":{}},{"type":"propose_containment","params":{"action":"network_isolate"}}]'),
  ('pb-c2-contain', 'Suspected C2 beacon containment',
   'On a C2/egress detection: alert, open a case, and propose isolating the source host.',
   'manual',
   '[{"type":"notify","params":{"severity":"critical"}},{"type":"open_incident","params":{}},{"type":"propose_containment","params":{"action":"network_isolate"}}]'),
  ('pb-sla-escalate', 'SLA-breach escalation',
   'On an SLA breach: raise a high-severity alert and notify the on-call owner.',
   'sla_breach',
   '[{"type":"notify","params":{"severity":"high"}}]'),
  ('pb-n8n-automation', 'Hand off to n8n automation',
   'Open a case, then hand the finding to the n8n automation engine to run the full automated-analyst workflow (enrich → correlate → alert → report).',
   'manual',
   '[{"type":"notify","params":{"severity":"high"}},{"type":"open_incident","params":{}},{"type":"webhook","params":{}}]')
ON CONFLICT (id) DO NOTHING;

-- ============ Autonomous Defense (Sentinel · Decoy · Mend · Forge) ============
-- Autonomy policy (singleton). advisory: propose only · reversible: auto reversible/low-blast
-- · full: auto reversible up to med-blast. Destructive actions are NEVER auto-executed.
-- Default is ADVISORY (review fix D1.7): nothing executes without a human until someone
-- deliberately raises the level. It used to default to 'reversible', so a fresh install
-- would auto-execute IP blocks with no human in the loop.
CREATE TABLE IF NOT EXISTS defense_policy (
    id         int PRIMARY KEY DEFAULT 1,
    level      text DEFAULT 'advisory',
    updated_by text,
    updated_at timestamptz DEFAULT now()
);
ALTER TABLE defense_policy ALTER COLUMN level SET DEFAULT 'advisory';
INSERT INTO defense_policy (id, level) VALUES (1, 'advisory') ON CONFLICT (id) DO NOTHING;
-- Existing installs: move ONLY the untouched old default. A level a human chose
-- (updated_by set) is respected, whatever it is.
UPDATE defense_policy SET level = 'advisory'
 WHERE id = 1 AND level = 'reversible' AND updated_by IS NULL;

-- Every autonomous decision (the traceable 'why it acted').
CREATE TABLE IF NOT EXISTS defense_decisions (
    id          bigserial PRIMARY KEY,
    finding_id  bigint,
    asset_id    text,
    title       text,
    verdict     text,                    -- CONTAIN | MONITOR | DISMISS
    action_type text,
    blast       text,                    -- none | low | med | high
    mode        text,                    -- autonomous | two_person_queued | advisory
    executed    boolean DEFAULT false,
    action_id   bigint,                  -- -> response_actions.id when an action was raised
    reason      text,
    latency_ms  int,
    created_at  timestamptz DEFAULT now()
);
CREATE INDEX IF NOT EXISTS defense_decisions_created ON defense_decisions (created_at DESC);

-- Deception: honeytokens a real user never touches; an attacker who does fires a tripwire.
CREATE TABLE IF NOT EXISTS honeytokens (
    id         bigserial PRIMARY KEY,
    name       text NOT NULL UNIQUE,
    kind       text NOT NULL,            -- credential | canary_file | decoy_service | decoy_host
    location   text,
    state      text DEFAULT 'armed',     -- armed | tripped
    tripped_at timestamptz,
    tripped_by text,
    created_at timestamptz DEFAULT now()
);
-- A decoy counts as real only once an agent reports it in place (services/intel-enricher/decoys.py).
ALTER TABLE honeytokens ADD COLUMN IF NOT EXISTS host_id text;
ALTER TABLE honeytokens ADD COLUMN IF NOT EXISTS path text;
ALTER TABLE honeytokens ADD COLUMN IF NOT EXISTS confirmed_at timestamptz;
ALTER TABLE honeytokens ADD COLUMN IF NOT EXISTS reads_watched boolean;
ALTER TABLE honeytokens ADD COLUMN IF NOT EXISTS rearmed_at timestamptz;

-- Self-healing remediation log.
CREATE TABLE IF NOT EXISTS remediations (
    id         bigserial PRIMARY KEY,
    target     text,
    asset_id   text,
    action     text,                     -- restore_baseline | kill_persistence | rollback_config
    detail     text,
    status     text DEFAULT 'completed',
    created_at timestamptz DEFAULT now()
);

-- D2: Suricata rules compiled from Nuclei templates and VERIFIED by the harness (fired on the
-- template's traffic, silent on benign captures). Offered, never deployed automatically:
-- deployment needs two distinct approvers, neither of them the importer.
CREATE TABLE IF NOT EXISTS generated_rules (
    sid          integer PRIMARY KEY,
    cve_id       text NOT NULL,
    template     text,
    rule         text NOT NULL,
    verification jsonb,
    status       text NOT NULL DEFAULT 'offered',   -- offered | approved | rejected
    offered_by   text,
    approvals    jsonb DEFAULT '[]'::jsonb,
    created_at   timestamptz DEFAULT now(),
    decided_at   timestamptz
);

-- Breach-and-attack emulation runs.
CREATE TABLE IF NOT EXISTS emulations (
    id         bigserial PRIMARY KEY,
    techniques jsonb,
    blocked    int,
    succeeded  int,
    created_at timestamptz DEFAULT now()
);
"""

# Finding lifecycle / risk-acceptance (DefectDojo pattern). findings is owned by the
# enrichment service, so these are applied in a separate guarded step that no-ops if the
# table doesn't exist yet (cold start) instead of aborting the core schema.
FINDINGS_AUGMENT = """
ALTER TABLE findings ADD COLUMN IF NOT EXISTS triage_status text DEFAULT 'open';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS triage_note text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS triaged_by text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS triaged_at timestamptz;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_accepted_until date;

-- Scoring columns. These are WRITTEN by the risk-engine (ml/db.py owns them) but READ
-- here by /risk/ranking and /findings/{id}/explain, and the risk-engine sits behind an
-- optional `ml` profile — so on a fresh install where it has never run, those endpoints
-- would 500 on a missing column rather than return an honest empty result.
--
-- The convention this follows is already established in the repo: a component ENSURES
-- the columns it READS, idempotently, even when it does not own them. It was adopted
-- after ml/db.py selected `attack`/`threat_intel` (owned by the optional intel-enricher)
-- and crashed the core risk engine on any clean checkout — a CI failure that stood for
-- seven weeks. Ensuring is cheap; discovering the coupling from a 500 is not.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_score numeric;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS ml_risk_score numeric;
-- exploitation prediction (ml/exploit_score.py): rank among not-yet-exploited CVEs, 0..1
ALTER TABLE findings ADD COLUMN IF NOT EXISTS exploit_pred_pct numeric;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS exploit_pred_basis text;
-- FR-RSK-04 (b): patch-by deadline from the time-to-exploitation curve (ml/patch_by.py)
ALTER TABLE findings ADD COLUMN IF NOT EXISTS patch_by date;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS patch_by_basis text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS exploit_curve jsonb;
-- A2 (enrichment writes it): installed | loaded | listening; NULL = not observed.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS runtime_tier text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_components jsonb;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_inapplicable jsonb;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_confidence jsonb;   -- FR-RSK-07 (written by the risk engine)
ALTER TABLE findings ADD COLUMN IF NOT EXISTS model_version text;
"""


# Least-privilege database role for the investigation orchestrator.
#
# The orchestrator reads untrusted evidence and feeds it to a language model, and
# docs/THREAT-MODEL.md §3.1 demonstrates a working prompt injection against it. It is
# therefore the service most likely to be induced to do something unintended - and until
# now it connected as `soc`, a SUPERUSER able to INSERT into response_actions and read
# users. The threat model's claim that it "cannot execute containment" described the code
# paths, not anything the database enforced. This makes it enforced.
#
# No REVOKE statements are needed and none are used: in PostgreSQL a freshly created role
# has NO privileges on existing tables, and PUBLIC holds none by default. Granting exactly
# what is required is therefore provably minimal, and safer than grant-then-revoke, which
# leaves the outcome dependent on the revoke list staying in step with the schema.
ORCHESTRATOR_ROLE = """
DO $$
DECLARE
    pw text := current_setting('vyrex.orch_password', true);
    t  text;
BEGIN
    IF pw IS NULL OR pw = '' THEN
        RAISE NOTICE 'vyrex.orch_password not set - skipping orchestrator role';
        RETURN;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vyrex_orchestrator') THEN
        EXECUTE format('CREATE ROLE vyrex_orchestrator LOGIN PASSWORD %L', pw);
    ELSE
        EXECUTE format('ALTER ROLE vyrex_orchestrator LOGIN PASSWORD %L', pw);
    END IF;

    EXECUTE format('GRANT CONNECT ON DATABASE %I TO vyrex_orchestrator', current_database());
    EXECUTE 'GRANT USAGE ON SCHEMA public TO vyrex_orchestrator';

    -- Its own orchestration tables, plus LangGraph's checkpoint tables: full DML. One table
    -- at a time and only if it exists: a single GRANT over a list fails on the first missing
    -- table, and the handler below then rolled back the WHOLE block, CREATE ROLE included.
    -- That is how the role was never created on a fresh install (found 2026-12-17): the
    -- checkpoint tables did not exist yet, and nobody could create them.
    FOREACH t IN ARRAY ARRAY['investigations', 'investigation_steps', 'investigation_evidence',
                             'triage_reports', 'investigation_outbox', 'analyst_beat', 'checkpoints',
                             'checkpoint_blobs', 'checkpoint_writes', 'checkpoint_migrations'] LOOP
        IF to_regclass('public.' || t) IS NOT NULL THEN
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO vyrex_orchestrator', t);
        ELSE
            RAISE NOTICE 'orchestrator role: table % not present yet; granted on next start', t;
        END IF;
    END LOOP;

    -- Evidence sources: SELECT only. It must never be able to edit a finding it is
    -- reasoning about, or the evidence and the verdict stop being independent.
    --
    -- This list must match every table the specialists actually read (see
    -- services/investigation-orchestrator/orchestrator/repository.py). compliance_results
    -- was missed on the first pass and asset_context died with InsufficientPrivilege - the
    -- run still completed, degraded, because branch isolation held, which is exactly how a
    -- missing grant hides. If a specialist starts reading a new table, add it here.
    FOREACH t IN ARRAY ARRAY['findings', 'assets', 'finding_explanations',
                             'incidents', 'incident_findings', 'compliance_results'] LOOP
        IF to_regclass('public.' || t) IS NOT NULL THEN
            EXECUTE format('GRANT SELECT ON %I TO vyrex_orchestrator', t);
        ELSE
            RAISE NOTICE 'orchestrator role: table % not present yet; granted on next start', t;
        END IF;
    END LOOP;

    EXECUTE 'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO vyrex_orchestrator';

    -- Everything else - response_actions, users, sessions, action_audit, access_audit,
    -- defense_policy, defense_decisions - is simply never granted.
EXCEPTION
    WHEN undefined_table THEN
        RAISE NOTICE 'orchestrator role: a referenced table is missing - deferring';
END $$;
"""


FEATURE_DDL = (sharing.DDL, timed.DDL, DUTY_DDL, ANALYST_DDL, SELF_CHECK_DDL, SLACK_DDL, MAILBOX_DDL)


def ensure_checkpoint_tables() -> None:
    """Create LangGraph's checkpoint tables the way its own setup() would (app/checkpoint_ddl.py).

    The orchestrator's least-privilege role has no CREATE on the schema, so without this it
    could never get resume-after-crash on a fresh install. Autocommit, one statement at a
    time: three of the migrations are CREATE INDEX CONCURRENTLY, which cannot run inside a
    transaction. Each applied migration is recorded in checkpoint_migrations, exactly as
    setup() records it, so the library sees nothing left to do.
    """
    from . import checkpoint_ddl
    try:
        with psycopg.connect(settings.postgres_dsn, autocommit=True) as conn:
            conn.execute(checkpoint_ddl.MIGRATIONS[0])
            row = conn.execute("SELECT max(v) FROM checkpoint_migrations").fetchone()
            done = -1 if row is None or row[0] is None else row[0]
            for v in range(done + 1, len(checkpoint_ddl.MIGRATIONS)):
                conn.execute(checkpoint_ddl.MIGRATIONS[v])
                conn.execute("INSERT INTO checkpoint_migrations (v) VALUES (%s) ON CONFLICT DO NOTHING", (v,))
        log.info("langgraph checkpoint tables ready (%s)", checkpoint_ddl.VERSION)
    except Exception as e:  # noqa: BLE001
        log.warning("checkpoint tables deferred: %s", e)


def ensure_orchestrator_role() -> None:
    """Create/refresh the least-privilege orchestrator role. Idempotent, best-effort.

    Runs from the API because only a superuser can create a role, and the API already
    owns schema migration. Skipped silently when ORCH_DB_PASSWORD is unset, so existing
    deployments keep working on the shared role rather than failing to start.
    """
    pw = getattr(settings, "orch_db_password", "") or ""
    if not pw:
        log.info("ORCH_DB_PASSWORD unset - orchestrator stays on the shared role")
        return
    try:
        with psycopg.connect(settings.postgres_dsn, autocommit=True) as conn:
            with conn.cursor() as cur:
                # Passed via set_config rather than interpolated into the DDL text, so the
                # password never appears in a SQL string this process builds.
                cur.execute("SELECT set_config('vyrex.orch_password', %s, false)", (pw,))
                cur.execute(ORCHESTRATOR_ROLE)
        log.info("orchestrator least-privilege role ready")
    except Exception as e:
        log.warning("orchestrator role deferred: %s", e)


def wait_for_database(timeout_s: float = 60.0, every_s: float = 2.0) -> None:
    """Block until PostgreSQL accepts a connection, or raise.

    ensure_schema() and seed_users() run once, at start. On a cold cluster start the API is
    usually up before the database, and both used to be skipped for good: the API then served
    with no tables and no administrator (seen on k3d, deploy/smoke/k3d-agent-command.sh).
    Production waits here and, past the limit, exits so that the kubelet starts it again."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            psycopg.connect(settings.postgres_dsn, connect_timeout=5).close()
            return
        except psycopg.OperationalError as e:
            if time.monotonic() >= deadline:
                raise RuntimeError(f"database not reachable after {timeout_s:.0f} s") from e
            log.warning("waiting for the database")
            time.sleep(every_s)


STARTUP_LOCK_ID = 0x56585343  # "VXSC"


@contextmanager
def startup_lock(timeout_s: float = 60.0, every_s: float = 0.5):
    """Let one API process at a time create tables and the first administrator.

    Two replicas starting on an empty database used to run the same CREATE statements side by
    side; one of them failed on a duplicate key and carried on (deploy/smoke/
    k3d-full-install.sh). It polls pg_try_advisory_lock instead of waiting in
    pg_advisory_lock: a blocked statement holds a snapshot, and CREATE INDEX CONCURRENTLY in
    the other process would wait for that snapshot, which is a deadlock. If the lock cannot be
    had, start-up continues without it, as before: every step is idempotent."""
    conn = None
    try:
        conn = psycopg.connect(settings.postgres_dsn, autocommit=True, connect_timeout=5)
        deadline = time.monotonic() + timeout_s
        while not conn.execute("SELECT pg_try_advisory_lock(%s)", (STARTUP_LOCK_ID,)).fetchone()[0]:
            if time.monotonic() >= deadline:
                log.warning("start-up lock still held after %.0f s, continuing without it", timeout_s)
                break
            time.sleep(every_s)
    except psycopg.Error as e:
        log.warning("start-up lock unavailable: %s", e)
    try:
        yield
    finally:
        if conn is not None:
            conn.close()          # ends the session, which releases the lock


def augment_findings() -> bool:
    """The findings table belongs to enrichment, which on a first start may create it after the API is
    up. The duty loop calls this again until it is there: it used to stay undone until a restart."""
    try:
        with psycopg.connect(settings.postgres_dsn, autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute(FINDINGS_AUGMENT)
        log.info("findings lifecycle columns ready")
        return True
    except Exception as e:
        log.info("findings augment deferred (table not present yet): %s", e)
        return False


def ensure_schema() -> None:
    try:
        with psycopg.connect(settings.postgres_dsn, autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute(DDL)
                for feature in FEATURE_DDL:          # each feature keeps its tables next to its code
                    cur.execute(feature)
        log.info("incident/response schema ready")
    except Exception as e:  # don't crash the API if the DB is briefly unavailable at boot
        log.warning("schema ensure deferred: %s", e)
    augment_findings()
    # The orchestrator cannot create LangGraph's checkpoint tables itself (no CREATE).
    ensure_checkpoint_tables()
    # Last, because it grants on tables the steps above create.
    ensure_orchestrator_role()
