"""enrichment — the assessment engine.

For each asset, read its latest host state from telemetry, run the three
assessment domains against the local feed mirror, and upsert findings. Runs once
(`--once`) or on an interval (default). Reads only local stores — no internet.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import time
from datetime import datetime, timezone

import compliance
import db
import domains
import evidence
import scan_imports
import scanners
import wazuh
from matcher import Matcher, detect_release

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("enrichment")


def env(k: str, d: str) -> str:
    return os.getenv(k) or d


def ts_dsn() -> str:
    return (f"host={env('TIMESCALE_HOST', 'timescaledb')} port={env('TIMESCALE_PORT_INTERNAL', '5432')} "
            f"dbname={env('TIMESCALE_DB', 'soc_telemetry')} user={env('TIMESCALE_USER', 'soc')} "
            f"password={env('TIMESCALE_PASSWORD', 'soc')}")


def pg_dsn() -> str:
    return (f"host={env('POSTGRES_HOST', 'postgres')} port={env('POSTGRES_PORT_INTERNAL', '5432')} "
            f"dbname={env('POSTGRES_DB', 'soc_central')} user={env('POSTGRES_USER', 'soc')} "
            f"password={env('POSTGRES_PASSWORD', 'soc')}")


def insecure_config() -> list[str]:
    """Production refuses to write evidence that someone with DB access could rewrite, and
    never falls back to the development database password (a chart that forgets to pass
    TIMESCALE_PASSWORD must fail loudly, not log in as soc/soc or loop on a refused login)."""
    if env("SOC_ENV", "development").lower() != "production":
        return []
    key = evidence.hmac_key()
    bad = ["AUDIT_HMAC_KEY"] if "change_me" in key.lower() or len(key) < 24 else []
    return bad + [k for k in ("POSTGRES_PASSWORD", "TIMESCALE_PASSWORD") if env(k, "soc") == "soc"]


def run_once() -> None:
    ts = db.connect(ts_dsn())
    pg = db.connect(pg_dsn())
    try:
        db.ensure_schema(pg)
        matcher = Matcher.load(pg)

        run_id = datetime.now(timezone.utc).strftime("run-%Y%m%dT%H%M%SZ")
        assets = db.list_assets(ts)
        now = time.monotonic()
        _assessed.update(a["host_id"] for a in assets
                         if now - _first_heard.setdefault(a["host_id"], now) >= SETTLE_SEC)
        log.info("assessing %d asset(s) [run_id=%s]", len(assets), run_id)
        total = comp_total = comp_appended = 0
        for a in assets:
            host_id = a["host_id"]
            os_info = db.os_for(ts, host_id) or {}
            os_name = os_info.get("name")
            packages, inventory_complete = db.inventory_for(ts, host_id)
            installed = {p["name"] for p in packages}
            flows = db.flows_for(ts, host_id)

            db.upsert_asset(pg, host_id, a.get("hostname"), os_name, None, a.get("last_seen"))

            # --- vulnerability assessment (Phase 3) ---
            release = detect_release(os_info)
            suppressed: list[dict] = []
            findings = []
            if matcher.has_mirror:
                findings += domains.assess_application(host_id, packages, matcher, release, suppressed)
            # A1/A2: processes still running replaced code, and how exposed each package is.
            runtime = db.runtime_for(ts, host_id)
            if matcher.has_mirror:
                findings += domains.assess_runtime(host_id, runtime, packages, matcher, release)
            domains.apply_runtime_tiers(findings, domains.runtime_index(runtime),
                                        db.runtime_window(ts, host_id) if runtime is not None else None)
            findings += domains.assess_system(host_id, installed, os_info, inventory_complete)
            findings += domains.assess_network(host_id, flows)
            n = db.upsert_findings(pg, findings)
            total += n
            # Without a mirror nothing matches, which must not close what an earlier run found.
            if inventory_complete and matcher.has_mirror:
                closed = db.auto_resolve(pg, host_id, {f["fingerprint"] for f in findings
                                                       if f["domain"] in ("application", "system")}, run_id,
                                         runtime_observed=runtime is not None)
                if closed:
                    log.info("asset=%s: %d finding(s) no longer detected, resolved automatically", host_id, closed)
            if suppressed:
                log.info("asset=%s release=%s: %d NVD match(es) left out, the distro already fixed them "
                         "or was never affected (e.g. %s)", host_id, ":".join(release or ()), len(suppressed),
                         "; ".join(f"{x['cve_id']} {x['package']}: {x['why']}" for x in suppressed[:3]))
                stale = db.mark_distro_fixed(pg, suppressed)
                if stale:
                    log.info("asset=%s: %d earlier finding(s) now carry the distro verdict in their "
                             "evidence; status is left to the analyst", host_id, stale)

            # --- compliance assessment (Phase 4): pass/fail/partial + hash-chained evidence ---
            kernel = db.osquery_latest(ts, host_id, "kernel_info")
            state = compliance.State(
                os=os_info,
                pkg_names={p.lower() for p in installed},
                kernel=(kernel[0] if kernel else None),
                listening=db.osquery_latest(ts, host_id, "listening_ports"),
                users=db.osquery_latest(ts, host_id, "logged_in_users"),
                inventory_complete=inventory_complete,
                observed=db.answered(ts, host_id),
                settings=(db.osquery_latest(ts, host_id, "host_settings") or [{}])[0],
            )
            results, theirs = compliance.evaluate_asset(state), wazuh.checks_for(ts, host_id)
            if theirs:
                results, second = wazuh.assess(host_id, theirs, results)
                total += db.upsert_findings(pg, second)
                wazuh.close_passed(pg, host_id, second, run_id)
            for result in results:
                record = {
                    "run_id": run_id, "asset_id": host_id, "rule_id": result["rule_id"],
                    "status": result["status"], "evidence": result["evidence"],
                    "evaluated_at": datetime.now(timezone.utc).isoformat(),
                }
                _, appended = db.record_compliance(pg, run_id, host_id, result, record)
                comp_total += 1
                comp_appended += appended

            log.info("asset=%s packages=%d flows=%d findings=%d compliance_rules=%d",
                     host_id, len(packages), len(flows), n, len(results))

        log.info("vuln findings upserted: %d", total)
        for domain, severity, count in db.summary(pg):
            log.info("  finding  %-12s %-8s %d", domain, severity, count)
        log.info("compliance results: %d evaluated, %d evidence record(s) appended (%d unchanged: "
                 "re-attested at least every %gh)", comp_total, comp_appended, comp_total - comp_appended,
                 db.EVIDENCE_HEARTBEAT_HOURS)
        for status, count in db.compliance_summary(pg):
            log.info("  compliance  %-16s %d", status, count)
        chain = evidence.verify_chain(db.evidence_rows(pg))
        # The head goes to the log pipeline too: an independent copy outside the database,
        # so rewriting the table would also mean rewriting logs that were already shipped.
        log.info("evidence chain: ok=%s length=%s keyed=%s head=%s%s", chain["ok"], chain["length"],
                 chain.get("keyed_records", 0), chain.get("head_hash", "-"),
                 "" if chain["ok"] else f" BROKEN at seq {chain['broken_at']}: {chain['reason']}")
    finally:
        ts.close()
        pg.close()


def run_scan(trivy_path: str, nuclei_path: str, asset_id: str) -> None:
    """Phase D: ingest Trivy/Nuclei scanner output as enriched findings."""
    pg = db.connect(pg_dsn())
    try:
        db.ensure_schema(pg)
        matcher = Matcher.load(pg)
        db.upsert_asset(pg, asset_id, asset_id, "scanned-target", None, datetime.now(timezone.utc))
        findings = []
        if trivy_path and os.path.exists(trivy_path):
            findings += scanners.parse_trivy(json.loads(open(trivy_path).read()), asset_id, matcher)
            log.info("trivy: parsed %s", trivy_path)
        if nuclei_path and os.path.exists(nuclei_path):
            recs = [json.loads(line) for line in open(nuclei_path) if line.strip()]
            # Each result belongs to the host its URL names (scanners.nuclei_asset).
            for host in sorted({scanners.nuclei_asset(r, asset_id) for r in recs} - {asset_id}):
                db.upsert_asset(pg, host, host, "scanned-target", None, datetime.now(timezone.utc))
            findings += scanners.parse_nuclei(recs, asset_id, matcher)
            log.info("nuclei: parsed %s (%d records)", nuclei_path, len(recs))
        n = db.upsert_findings(pg, findings)
        log.info("scan-ingest: %d finding(s) upserted (asset=%s)", n, asset_id)
        with pg.cursor() as cur:
            cur.execute("SELECT source_tool, count(*) FROM findings GROUP BY source_tool ORDER BY 1")
            for st, cnt in cur.fetchall():
                log.info("  findings source_tool %-10s %d", st, cnt)
    finally:
        pg.close()


LOOK_SEC = float(env("SCAN_LOOK_SEC", "3"))
SETTLE_SEC = 10                      # a new machine sends its package list in parts
_first_heard: dict[str, float] = {}
_assessed: set[str] = set()


def between_runs(interval: float) -> None:
    """Wait for the next assessment, reading scanner reports as they come in. Returns early for
    a machine never assessed before: it used to have no compliance result and no known hole
    for up to a whole interval."""
    end = time.monotonic() + interval
    while time.monotonic() < end:
        time.sleep(min(LOOK_SEC, max(0.1, end - time.monotonic())))
        try:
            with db.connect(pg_dsn()) as pg:
                jobs = scan_imports.waiting(pg)
                if jobs:
                    matcher = Matcher.load(pg)
                    for j in jobs:
                        scan_imports.read(pg, matcher, j["id"])
            with db.connect(ts_dsn()) as ts:
                now = time.monotonic()
                for h in db.hosts_heard(ts):
                    _first_heard.setdefault(h, now)
            if any(now - t >= SETTLE_SEC for h, t in _first_heard.items() if h not in _assessed):
                return
        except Exception as e:  # noqa: BLE001 - a database restart ends this look, not the service
            log.warning("could not look for scanner reports: %s", e)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true", help="run a single assessment and exit")
    ap.add_argument("--interval", type=int, default=int(env("ASSESS_INTERVAL", "120")))
    ap.add_argument("--scan", action="store_true", help="ingest Trivy/Nuclei scanner output (Phase D)")
    ap.add_argument("--trivy", default=env("TRIVY_JSON", "/app/fixtures/trivy_report.json"))
    ap.add_argument("--nuclei", default=env("NUCLEI_JSONL", "/app/fixtures/nuclei_findings.jsonl"))
    ap.add_argument("--asset", default=env("SCAN_ASSET_ID", "scan-target-01"))
    args = ap.parse_args()

    bad = insecure_config()
    if bad:
        raise SystemExit(f"refusing to start in production: {', '.join(bad)} missing or weak "
                         "(AUDIT_HMAC_KEY keys the compliance evidence chain; the passwords must "
                         "not be the development default)")
    if not evidence.hmac_key():
        log.warning("AUDIT_HMAC_KEY not set: evidence records are unkeyed SHA-256, which anyone "
                    "with database write access can rewrite undetected")

    if args.scan:
        run_scan(args.trivy, args.nuclei, args.asset)
        return

    if args.once or args.interval <= 0:
        run_once()
        return

    log.info("enrichment loop every %ds", args.interval)
    while True:
        try:
            run_once()
        except Exception as e:  # keep the loop alive across transient DB hiccups
            log.error("assessment run failed: %s", e)
        between_runs(args.interval)


if __name__ == "__main__":
    main()
