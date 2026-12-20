"""SOC Central API — application entrypoint.

Phase 0 scope: a thin, observable FastAPI skeleton that proves the platform
stack is wired together (liveness, readiness against the data stores, version).
The ~30 domain endpoints (assets, findings, incidents, compliance, scoring,
feedback) are layered on in later phases.
"""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import access_audit, auth_guard, db, metrics, passwords, schema
from .config import settings
from .routers import (
    agent,
    agent_credentials,
    alerts,
    analytics,
    auth,
    automation,
    blindspots,
    casework,
    compliance,
    decision,
    defense,
    detrules,
    findings,
    freshness,
    generated_rules,
    health,
    hunts,
    identity,
    incidents,
    insights,
    intel,
    investigations,
    notifications,
    playbooks,
    reports,
    response,
    risk,
    search,
    toolkit,
    triage,
    vex,
    users,
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Fail loudly rather than run production on placeholder secrets (review fix D1.5): a
    # crash-looping container is noticed; a production SOC on `change_me` passwords is not.
    if settings.soc_env.lower() == "production" and (bad := settings.insecure_secrets()):
        raise RuntimeError("refusing to start in production with placeholder or weak secrets: "
                           + ", ".join(bad) + " (set strong values of 12+ characters)")
    if settings.soc_env.lower() == "production":
        schema.wait_for_database()
    with schema.startup_lock():     # one replica at a time
        schema.ensure_schema()      # incident/response tables (idempotent)
        auth.seed_users()           # seed admin/analyst/viewer if absent
    await db.open_pool()    # shared connections for every request (benchmark B3)
    # FR-SEC-06 (c): how many accounts still hold a hash below policy (count only, no names).
    await passwords.warn_weak_hashes()
    try:
        yield
    finally:
        await db.close_pool()


app = FastAPI(
    title="VYREX API",
    version=settings.soc_version,
    summary="VYREX — centralized SOC & vulnerability-intelligence backend",
    docs_url="/docs",
    openapi_url="/openapi.json",
    lifespan=lifespan,
)

# The console is served same-origin via the nginx /api proxy, so CORS isn't needed in
# the normal topology. We still allow it (configurable) so the API can be hit directly
# from a dev console on another port or from Swagger during development.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allow_origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Observability + governance middlewares. Starlette runs the LAST-added first, so the
# order below makes metrics outermost (counts everything, incl. 401/403), then access
# audit (records who was denied), then the auth guard (rejects before routing). See
# THREAT-MODEL.md TB2; enforcement is controlled by settings.auth_required.
app.middleware("http")(auth_guard.auth_guard_middleware)
app.middleware("http")(access_audit.access_audit_middleware)
app.middleware("http")(metrics.metrics_middleware)

app.include_router(health.router)
app.include_router(findings.router)
app.include_router(compliance.router)
app.include_router(risk.router)
app.include_router(incidents.router)
app.include_router(response.router)
app.include_router(insights.router)
app.include_router(identity.router)
app.include_router(notifications.router)
app.include_router(triage.router)
app.include_router(casework.router)
app.include_router(playbooks.router)
app.include_router(intel.router)
app.include_router(hunts.router)
app.include_router(agent_credentials.router)
app.include_router(search.router)
app.include_router(reports.router)
app.include_router(analytics.router)
app.include_router(detrules.router)
app.include_router(blindspots.router)
app.include_router(freshness.router)
app.include_router(vex.router)
app.include_router(generated_rules.router)
app.include_router(alerts.router)
app.include_router(auth.router)
app.include_router(users.router)
app.include_router(toolkit.router)
app.include_router(automation.router)
app.include_router(agent.router)
app.include_router(defense.router)
app.include_router(investigations.router)
app.include_router(decision.router)


@app.get("/metrics", tags=["system"], summary="Prometheus metrics")
async def prometheus_metrics():
    return metrics.metrics_endpoint()


@app.get("/", tags=["system"], summary="Service banner")
async def root() -> dict:
    return {
        "service": "vyrex-api",
        "version": settings.soc_version,
        "docs": "/docs",
        "health": "/health",
        "ready": "/health/ready",
    }
