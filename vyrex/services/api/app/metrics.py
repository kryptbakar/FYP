"""Prometheus instrumentation for the API.

Exposes request counts and latency at /metrics so Prometheus can scrape the API and
Grafana can chart it. Labels use the matched *route template* (not the raw path) to keep
cardinality bounded — `/findings/{finding_id}` is one series, not one per id.
"""
from __future__ import annotations

import time

from fastapi import Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, REGISTRY, Counter, Gauge, Histogram, generate_latest
from prometheus_client.core import GaugeMetricFamily

REQUESTS = Counter(
    "soc_http_requests_total", "Total HTTP requests",
    ["method", "path", "status"],
)
LATENCY = Histogram(
    "soc_http_request_duration_seconds", "HTTP request latency (seconds)",
    ["method", "path"],
)


async def metrics_middleware(request: Request, call_next):
    start = time.perf_counter()
    response = await call_next(request)
    route = request.scope.get("route")
    path = getattr(route, "path", request.url.path)
    if path == "/metrics":
        return response  # don't measure the scrape itself
    elapsed = time.perf_counter() - start
    REQUESTS.labels(request.method, path, str(response.status_code)).inc()
    if not request.query_params.get("wait"):     # a poll the server holds open on purpose is not slow
        LATENCY.labels(request.method, path).observe(elapsed)
    return response


FAILING = Gauge("vyrex_check_failing", "Self-checks of this kind that fail now (0 = fine)", ["check"])
FINDINGS = Gauge("vyrex_open_findings", "Open findings", ["severity"])
CASES = Gauge("vyrex_open_incidents", "Cases that are not resolved or closed")


async def _site() -> None:
    """What the site looks like now, so that Prometheus can keep its history. Only the kind of a check is
    given (agent, not agent:<host>): this page needs no sign-in."""
    from . import db
    from .attention import CLOSED
    rows = await db.fetch("SELECT split_part(name, ':', 1) AS kind, count(*) FILTER (WHERE NOT ok) AS n FROM self_checks GROUP BY 1")
    found = await db.fetch("""SELECT lower(COALESCE(severity, 'unknown')) AS severity, count(*) AS n FROM findings
        WHERE COALESCE(triage_status, 'open') <> ALL(%(c)s) GROUP BY 1""", {"c": list(CLOSED)})
    cases = await db.fetch_one("SELECT count(*) AS n FROM incidents WHERE status NOT IN ('resolved', 'closed')")
    FAILING.clear()
    FINDINGS.clear()
    for r in rows:
        FAILING.labels(r["kind"]).set(int(r["n"]))
    for sev in ("critical", "high", "medium", "low"):
        FINDINGS.labels(sev).set(0)
    for r in found:
        FINDINGS.labels(r["severity"]).set(int(r["n"]))
    CASES.set(int(cases["n"]) if cases else 0)


async def metrics_endpoint() -> Response:
    try:
        await _site()
    except Exception:  # noqa: BLE001  (a scrape must never fail because the database does)
        FAILING.clear()
        FINDINGS.clear()
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


class AnchorCollector:
    """FR-SEC-08 (a): how old the latest auditor-signed checkpoint is, per chain.

    Read from the anchor folder at scrape time (cached for `ttl` seconds: verifying every
    signature on every 15 s scrape is wasted work), so no database query. Alert on
    ``vyrex_audit_anchor_stale == 1`` (no signed checkpoint within AUDIT_ANCHOR_MAX_AGE_H),
    ``vyrex_audit_anchor_invalid_files > 0`` (an unsigned or forged file on the media) and,
    in production, ``vyrex_audit_anchor_configured == 0`` (no auditor key pinned at all).
    """

    def __init__(self, ttl: float = 60.0, now=None):
        self.ttl, self._now = ttl, now
        self._cache: tuple[float, dict] | None = None

    def _state(self) -> dict | None:
        from . import anchors
        t = time.monotonic()
        if self._cache and t - self._cache[0] < self.ttl:
            return self._cache[1]
        try:
            found, problems = anchors.load_anchors()
            state = anchors.freshness(found, problems, self._now() if self._now else None)
        except Exception:  # noqa: BLE001  (a scrape must never fail because of this)
            state = None
        self._cache = (t, state)
        return state

    def collect(self):
        state = self._state()
        if state is None:
            return
        configured = GaugeMetricFamily("vyrex_audit_anchor_configured",
                                       "1 if an auditor public key is pinned (AUDIT_ANCHOR_PUBKEY)")
        configured.add_metric([], 1.0 if state["configured"] else 0.0)
        yield configured
        invalid = GaugeMetricFamily("vyrex_audit_anchor_invalid_files",
                                    "checkpoint files on the anchor media without a valid auditor signature")
        invalid.add_metric([], float(state["invalid_files"]))
        yield invalid
        if not state["configured"]:
            return               # nothing can be anchored without the key; `configured` says so
        stale = GaugeMetricFamily("vyrex_audit_anchor_stale",
                                  "1 if no auditor-signed checkpoint covers the chain within "
                                  "AUDIT_ANCHOR_MAX_AGE_H hours", labels=["chain"])
        age = GaugeMetricFamily("vyrex_audit_anchor_age_hours",
                                "hours since the latest auditor-signed checkpoint of the chain", labels=["chain"])
        for chain, c in state["chains"].items():
            stale.add_metric([chain], 1.0 if c["stale"] else 0.0)
            if c["age_hours"] is not None:
                age.add_metric([chain], round(c["age_hours"], 3))
        yield stale
        yield age


ANCHORS = AnchorCollector()
try:
    REGISTRY.register(ANCHORS)
except ValueError:  # already registered (module reloaded in a test)
    pass
