"""Application configuration, loaded from environment variables.

Twelve-factor style: all config comes from the environment (see ../../.env.example).
Nothing here is secret-bearing by default; real secrets are injected at runtime.
"""
from __future__ import annotations

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # General
    soc_env: str = "development"
    soc_version: str = "1.0.0"

    # API
    api_log_level: str = "info"
    # Authentication enforcement. Off by default so the local demo/dev stack stays
    # frictionless; ALWAYS on when soc_env=production (see `auth_required`). When on,
    # every non-public route requires a principal (oauth2-proxy header OR a local
    # session token) and RBAC gates writes/response. See THREAT-MODEL.md TB2.
    api_auth_required: bool = False
    # Console origins allowed for direct (non-proxied) browser calls. Comma-separated,
    # or "*" for any. In the normal topology the console is same-origin via nginx /api.
    cors_allow_origins_raw: str = "*"

    # PostgreSQL (transactional)
    postgres_host: str = "postgres"
    postgres_port: int = 5432
    postgres_db: str = "soc_central"
    postgres_user: str = "soc"
    postgres_password: str = "soc"

    # OpenSearch (search). Used only for the readiness probe in Phase 0.
    opensearch_host: str = "opensearch"
    opensearch_port: int = 9200
    opensearch_scheme: str = "http"
    # NFR-SEC-06: in production OpenSearch speaks TLS with the cluster's own CA and requires
    # credentials (the soc-opensearch secret). These were never read, so with the chart's
    # `scheme: https` every client would have rejected the internal CA, and with security on
    # every request would have been refused.
    opensearch_ca_file: str = ""              # PEM of the CA that signed OpenSearch's cert
    opensearch_user: str = ""
    opensearch_password: str = ""
    # NFR-SEC-04 (app/retention.py): raw telemetry older than this is purged; the telemetry
    # store's DSN and the workers' index name. Findings and audit chains are kept.
    telemetry_retention_days: int = 90
    telemetry_purge: bool = False      # the duty loop runs it once a day; the chart has a CronJob instead
    timescale_dsn: str = ""
    telemetry_index: str = "telemetry-v1"

    # The self-check (app/selfcheck.py): after how many silent minutes an agent is reported, whose
    # certificates are watched, and from which age the vulnerability data counts as old.
    agent_silent_min: int = 10
    cert_watch: str = "ingest-edge:8443"
    feeds_old_days: int = 30

    # NATS JetStream (broker). Readiness probe does a TCP connect in Phase 0.
    nats_host: str = "nats"
    nats_port: int = 4222
    nats_monitor_port: int = 8222      # the broker's own figures; without them the queue is not judged

    # Automation: default n8n webhook a playbook "webhook" step POSTs to (self-hosted, internal).
    n8n_webhook_url: str = "http://n8n:5678/webhook/vyrex"
    n8n_base_url: str = "http://n8n:5678"
    n8n_api_key: str = ""   # optional: enables live execution status in the Automation view

    # Alert delivery (app/delivery.py). E-mail goes to the site's own mail server; without
    # SMTP_HOST an e-mail alert is reported as failed, never as sent.
    smtp_host: str = ""
    smtp_port: int = 25
    smtp_from: str = "vyrex@site.local"
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_tls: str = "none"             # none | starttls | tls
    smtp_ca: str = ""                  # CA file, when the mail server uses the site's own CA
    alert_allow_public: bool = False   # may a webhook or chat channel point outside this site?

    # The mailbox people forward suspicious e-mails to (app/mailbox.py, docs/REPORTED-MAIL.md). Off without a
    # host, a user, a password and OWN_DOMAINS. Answers go out through SMTP_HOST above.
    report_imap_host: str = ""
    report_imap_port: int = 993
    report_imap_tls: str = "tls"       # tls | starttls | none
    report_imap_ca: str = ""           # CA file, when the mail server uses the site's own CA
    report_imap_user: str = ""
    report_imap_password: str = ""
    report_imap_folder: str = "INBOX"
    report_address: str = ""           # the address people send to, when it is not the user name; answers come from it
    report_answer: bool = True         # answer the person who reported?
    report_contact: str = ""           # how to reach the security team, written into every answer
    report_every_s: int = 20
    report_keep_days: int = 365        # what was reported and by whom; 0 = keep
    mail_auth_server: str = ""         # the name(s) this site's mail server writes in Authentication-Results

    # VYREX as a member of the SOC's Slack channel (app/slack.py, docs/SLACK.md). Slack is a service on
    # the internet: whoever puts these tokens on the server decides that alerts may go there.
    slack_bot_token: str = ""          # xoxb-...: may write
    slack_app_token: str = ""          # xapp-...: may listen (buttons, questions); empty = VYREX only talks
    slack_channel: str = ""            # the channel's ID (C...) or #name
    slack_details: str = "full"        # full | short (no machine, person, address or hole is named)
    slack_mention: str = "channel"     # who is notified by a critical alert: channel | here | none | S0123 (a group)
    slack_daily_at: str = "08:00"      # the morning message, on the site's clock; empty = none
    slack_api: str = "https://slack.com/api"
    slack_proxy: str = ""              # http://host:port, the one way out of a sealed site
    site_timezone: str = "Asia/Karachi"
    console_url: str = ""              # http://vyrex.site.local:3001: links in messages lead there

    # Work that must happen without anybody pressing a button (app/duty.py): alerts, cases,
    # playbooks, delivery, expiry, snapshots. Seconds between rounds; 0 = off.
    duty_interval_s: float = 5.0

    # Self-hosted LLM (air-gapped) for the agentic AI-analyst loop.
    ollama_url: str = "http://ollama:11434"
    ollama_model: str = "llama3.2:3b"
    # CPU threads of the model, 0 = the model server decides. The same number as for the orchestrator
    # and n8n, or Ollama loads the model again for each of them (docs/AGENT-ORCHESTRATION.md).
    llm_threads: int = 4
    # Generation timeouts, in seconds. These were hardcoded literals in agent.py, which
    # made them undiscoverable and impossible to tune per deployment - and they are the
    # numbers most likely to need tuning, because CPU-only inference varies by an order of
    # magnitude with model size (measured: 3B ~45-110 s, qwen3:4b did not finish in 900 s;
    # docs/AGENT-ORCHESTRATION.md §7). Investigate gets longer than triage because it
    # reasons over a whole incident rather than one finding.
    ollama_triage_timeout_s: int = 180
    ollama_investigate_timeout_s: int = 240
    # Health probe only - must stay short so /agent/status cannot hang the console.
    ollama_probe_timeout_s: int = 4

    # Admission control for POST /investigations (app/ratelimit.py). The endpoint answers
    # in milliseconds but commits ~2 minutes of serial inference, so the cost is invisible
    # at the edge and one loop over the finding list buys hours of queue.
    investigation_rate_limit: int = 10        # accepted new requests per requester...
    investigation_rate_window_s: int = 60     # ...per this window; 0 disables
    # Investigations the AI analyst may start by itself per hour (app/analyst.py). 0: only when asked.
    investigate_per_hour: int = 12
    investigation_max_queue: int = 25         # refuse when the outbox is this deep; 0 disables

    # The automation engine's (n8n) own identity: role "automation", which can read, correlate, open
    # cases, ask for investigations and reports, and ASK for containment. It can never approve one
    # (auth_guard.AUTOMATION_WRITES). Blank: it has no identity, and with sign-in on it is refused.
    automation_token: str = ""

    # Password for the least-privilege `vyrex_orchestrator` DB role (schema.py). Blank
    # keeps the orchestrator on the shared `soc` superuser, which is how it shipped before
    # 2026-08-28 - set it in .env and the role is created and enforced at API startup.
    orch_db_password: str = ""

    # Identity hardening (review fix D1.4).
    # oauth2-proxy identity headers are honoured ONLY when the request also carries
    # `x-vyrex-proxy-auth: <this secret>`, which the trusted proxy injects. Empty = never
    # trust identity headers. Before, any caller that could reach the API port could send
    # X-Auth-Request-User/-Groups and be treated as that user — admin included.
    proxy_shared_secret: str = ""
    # Proxies whose X-Real-IP header names the real client (hostnames, IPs or CIDRs,
    # comma-separated): used by the per-IP login throttle (routers/auth.py `_client_ip`).
    # Compose: the console's nginx. K3s: the pod network the ingress and console run in.
    trusted_proxies: str = "console"
    # Exact group names (comma-separated, case-insensitive) per role. Matching used to be
    # a substring test, so a group called "not-an-admin" granted admin. Defaults match
    # the Keycloak realm roles (deploy/identity/realm-soc-central.json).
    admin_groups_raw: str = "soc-admin,admin,vyrex-admin"
    analyst_groups_raw: str = "soc-analyst,analyst,vyrex-analyst"
    # FR-SEC-05: approving containment is its own role, separate from administration.
    approver_groups_raw: str = "soc-approver,approver,vyrex-approver"
    # A newly granted approver role does not count towards a containment quorum for this
    # long, so an administrator cannot grant a role and use it at once (FR-SEC-05 c).
    approver_cooling_off_h: float = 24.0
    # FR-SEC-04: second factor (TOTP, app/mfa.py). Unset: enforced in production only.
    mfa_required: bool | None = None
    mfa_roles_raw: str = "admin,approver"     # roles that must present a code at sign-in
    mfa_key: str = ""                         # encrypts TOTP secrets at rest; held outside the DB
    # Keycloak enforces OTP for header-identity admins/approvers (configure it in the realm).
    idp_enforces_mfa: bool = True
    viewer_groups_raw: str = "soc-viewer,viewer,vyrex-viewer"
    session_ttl_s: int = 8 * 3600           # sessions used to live forever
    login_max_failures: int = 5             # per username AND per client IP...
    login_failure_window_s: int = 900       # ...within this window, then 429
    # Production never gets the demo users; on first boot it creates `admin` with a random
    # password written here (0600), to be changed via POST /auth/password.
    initial_admin_password_file: str = "/tmp/vyrex-initial-admin-password"

    # Key for the action-audit HMAC chain (review fix D1.6). Held OUTSIDE the database, so
    # write access to the DB alone cannot rewrite history undetected. Required in production.
    audit_hmac_key: str = ""
    # FR-SEC-07 rotation (app/audit_keys.py): the current key's id (blank = k0, the original
    # unnamed key) and the retired keys, each pinned to the last seq it signed per chain (JSON).
    audit_hmac_key_id: str = ""
    audit_hmac_retired_keys: str = ""
    # FR-SEC-08: audit chains anchored outside the operators' reach (app/anchors.py). The
    # AUDITOR's minisign public key, and the read-only folder of auditor-signed checkpoints
    # (write-once media). With no key pinned the chains are reported as not anchored.
    audit_anchor_pubkey: str = ""
    audit_anchor_dir: str = "/anchors"
    audit_anchor_max_age_h: float = 26.0     # daily checkpoints, with two hours' slack
    site_name: str = "vyrex"
    # Highest seq that may still be an unkeyed (sha256) legacy record, per chain. Without a
    # pin, a forger with DB access could relabel EVERY record 'sha256', recompute plain hashes
    # from genesis, and verify passed: the key protected nothing. The pin lives outside the
    # database for the same reason the key does. Unset = no limit in development, 0 (every
    # record must be keyed) in production.
    audit_legacy_max_seq: int | None = None        # action_audit
    evidence_legacy_max_seq: int | None = None     # compliance_evidence

    @field_validator("audit_legacy_max_seq", "evidence_legacy_max_seq",
                     "agent_shared_token_allowed", "mfa_required", mode="before")
    @classmethod
    def _blank_is_unset(cls, v):
        # compose passes `${VAR:-}`, i.e. an empty string, when the pin is not configured
        return None if isinstance(v, str) and not v.strip() else v

    @property
    def shared_agent_token_allowed(self) -> bool:
        if self.agent_shared_token_allowed is not None:
            return self.agent_shared_token_allowed
        return self.soc_env.lower() != "production"

    def legacy_limit(self, pinned: int | None) -> int | None:
        if pinned is not None:
            return pinned
        return 0 if self.soc_env.lower() == "production" else None

    # Active response (Phase 6): shared agent token + Ed25519 command-signing key path.
    ingest_agent_token: str = ""
    # May the shared fleet token still act on the agent command/hunt channel, for agents that
    # have no per-agent credential? Unset: yes in development, NO in production.
    agent_shared_token_allowed: bool | None = None
    command_signing_key: str = "/keys/command_signing.key"
    two_person_min: int = 2  # distinct approvers required for a destructive action
    # FR-RSP-07: a containment request that has waited this long for approval is closed as
    # expired; the situation it was raised for has probably changed.
    action_expiry_hours: float = 4.0
    # NFR-SEC-05: an agent whose clock is further than this from the server's is flagged.
    clock_skew_flag_s: float = 60.0
    # FR-RSP-07: the action types this site allows, comma-separated. Empty: every type the
    # API knows. Re-checked when the quorum is reached, so narrowing it stops pending ones.
    response_allowed_actions: str = ""

    # Autonomous defense (app/autodefense.py). Seconds between looks at new findings; 0 = off.
    defense_interval_s: float = 2.0
    defense_fresh_s: float = 900.0            # an older event is no longer a reason to act alone
    defense_block_minutes: int = 15           # first block of an address; doubles each time it returns
    defense_pause_minutes: int = 10
    defense_max_per_host_hour: int = 6        # past any of these limits, people are asked instead
    defense_max_per_hour: int = 30
    defense_max_hosts_per_address: int = 5    # blocked on this many hosts: perhaps a shared address
    defense_max_failures_hour: int = 5
    defense_max_open_proposals: int = 20
    defense_protected_hosts: str = ""         # agent or host ids where the engine only ever asks
    defense_never_block: str = ""             # addresses and networks it never blocks, nor asks to
    own_domains_raw: str = ""                 # OWN_DOMAINS: this site's mail domains, for the phishing check
    defense_level_max_hours: int = 720        # a level above advisory lapses; two people renew it
    mend_paths: str = ("/etc/sudoers,/etc/sudoers.d,/etc/crontab,/etc/cron.d,/etc/cron.hourly,/etc/cron.daily,/etc/pam.d,"
                       "/etc/ssh/sshd_config,/etc/ssh/sshd_config.d,/etc/ld.so.preload,/etc/systemd/system,/etc/profile.d,"
                       "/root/.ssh/authorized_keys")      # what agents keep good copies of (agent/config.go)

    def insecure_secrets(self) -> list[str]:
        """Names of secrets still on a placeholder, a known default, or too short (D1.5).

        Production refuses to start while this is non-empty. The stack shipped with
        `change_me_*` placeholders and a `soc` database password as defaults, and nothing
        stopped a production deploy from running on them. Optional secrets are only checked
        when set (an empty agent token now means the agent channel is CLOSED, not open).
        """
        weak = {"soc", "admin", "password", "secret", "vyrex", "changeme"}
        checks = {"POSTGRES_PASSWORD": self.postgres_password,
                  "AUDIT_HMAC_KEY": self.audit_hmac_key}          # required: unkeyed = rewritable
        if self.soc_env.lower() == "production" and self.mfa_enforced:
            checks["MFA_KEY"] = self.mfa_key          # TOTP secrets must not sit in the DB in clear
        for name, val in (("INGEST_AGENT_TOKEN", self.ingest_agent_token),
                          ("ORCH_DB_PASSWORD", self.orch_db_password),
                          ("AUTOMATION_TOKEN", self.automation_token),
                          ("PROXY_SHARED_SECRET", self.proxy_shared_secret)):
            if val:
                checks[name] = val
        return sorted(k for k, v in checks.items()
                      if "change_me" in v.lower() or v.lower() in weak or len(v) < 12)

    @property
    def mfa_enforced(self) -> bool:
        if self.mfa_required is not None:
            return self.mfa_required
        return self.soc_env.lower() == "production"

    @property
    def mfa_roles(self) -> set[str]:
        return {r.strip() for r in self.mfa_roles_raw.split(",") if r.strip()}

    @property
    def auth_required(self) -> bool:
        """Enforced whenever explicitly enabled OR the deployment is production.
        Production must never run unauthenticated, regardless of the flag."""
        return self.api_auth_required or self.soc_env.lower() == "production"

    @property
    def own_domains(self) -> list[str]:
        return [d.strip().lower().lstrip("@") for d in self.own_domains_raw.split(",") if d.strip()]

    @property
    def cors_allow_origins(self) -> list[str]:
        raw = self.cors_allow_origins_raw.strip()
        if raw == "*" or not raw:
            return ["*"]
        return [o.strip() for o in raw.split(",") if o.strip()]

    @property
    def postgres_dsn(self) -> str:
        return (
            f"host={self.postgres_host} port={self.postgres_port} "
            f"dbname={self.postgres_db} user={self.postgres_user} "
            f"password={self.postgres_password}"
        )

    @property
    def opensearch_url(self) -> str:
        return f"{self.opensearch_scheme}://{self.opensearch_host}:{self.opensearch_port}"

    @property
    def opensearch_verify(self):
        """httpx `verify=`: an SSL context trusting the cluster CA when given, else the system
        store; never off. (httpx 0.28 deprecates a CA path string here, hence the context.)"""
        return self.opensearch_ssl_context() if self.opensearch_ca_file else True

    @property
    def opensearch_auth(self) -> tuple[str, str] | None:
        return (self.opensearch_user, self.opensearch_password) if self.opensearch_user else None

    def opensearch_ssl_context(self):
        """ssl context for urllib callers (verifies against the cluster CA when given)."""
        import ssl
        ctx = ssl.create_default_context(cafile=self.opensearch_ca_file or None)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def opensearch_headers(self) -> dict:
        if not self.opensearch_user:
            return {}
        import base64
        tok = base64.b64encode(f"{self.opensearch_user}:{self.opensearch_password}".encode()).decode()
        return {"Authorization": f"Basic {tok}"}


settings = Settings()
