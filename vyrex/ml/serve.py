"""Scoring that nobody has to start (`python run.py serve`, the default of the container).

A finding without a score is not ranked, raises no alert and opens no case. Scoring used to be a
command somebody typed, so on an installation left alone an attack was detected and then waited.

This parent looks every few seconds and starts the work as a child process, so the memory of
XGBoost is given back between passes. What makes it work:

  a finding without a score        score, within RISK_LOOK_SEC (5)
  a machine's worth was changed    score, at once
  RISK_INTERVAL (180 s) passed     score (enrichment, triage and exposure change the inputs)
  no model yet                     train, then score
  RISK_RETRAIN_LABELS (10) labels  train again, at most every 6 hours
  a new CVE, or a day passed       exploit-predict (RISK_PREDICT_HOURS, 0 = never), at most every minute
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

log = logging.getLogger("risk-engine.serve")
HERE = Path(__file__).resolve().parent
RETRAIN_EVERY_S = 6 * 3600
PREDICT_RETRY_S = 3600      # the same CVEs still without a forecast: the mirror does not know them
PREDICT_NEW_S = 60


def _env(name: str, default: int) -> int:
    return int(os.getenv(name) or default)


def _model_at(meta: Path) -> float | None:
    try:
        return meta.stat().st_mtime
    except OSError:
        return None


def look(pg) -> dict:
    """What is waiting. A column or table another service has not made yet counts as nothing, and is
    not asked for: on a new site every look put an error into the database's log."""
    there = {(r["t"], r["c"]) for r in pg.execute("SELECT table_name AS t, column_name AS c FROM information_schema.columns WHERE table_name IN ('findings', 'assets', 'analyst_feedback')").fetchall()}

    def one(sql: str, *args):
        table = sql.split(" FROM ")[-1].split()[0]
        if any((table, c) not in there for c in ("risk_score", "exploit_pred_at", "context_changed_at", "label_priority", "cve_id") if c in sql) or table not in {t for t, _ in there}:
            return 0
        try:
            return pg.execute(sql, args).fetchone()["n"]
        except (psycopg.errors.UndefinedTable, psycopg.errors.UndefinedColumn):
            return 0
    return {"findings": one("SELECT count(*) AS n FROM findings"), "unscored": one("SELECT count(*) AS n FROM findings WHERE risk_score IS NULL"),
            "waiting": one("SELECT md5(string_agg(id::text, ',' ORDER BY id)) AS n FROM findings WHERE risk_score IS NULL"),
            "labels": lambda since: one("SELECT count(*) AS n FROM analyst_feedback WHERE label_priority IS NOT NULL AND created_at > to_timestamp(%s)", since),
            "unpredicted": one("SELECT md5(string_agg(DISTINCT cve_id, ',' ORDER BY cve_id)) AS n FROM findings WHERE cve_id IS NOT NULL AND exploit_pred_at IS NULL"),
            "context": one("SELECT coalesce(extract(epoch FROM max(context_changed_at)), 0)::float8 AS n FROM assets"),
            "cves": one("SELECT count(DISTINCT cve_id) AS n FROM findings WHERE cve_id IS NOT NULL")}


def due(w: dict, now: float, last: dict, model_at: float | None, cfg: dict) -> str | None:
    """The one job to start now, or None. `last` holds when each job last STARTED."""
    def since(job):
        return now - last.get(job, float("-inf"))
    if not w["findings"]:
        return None
    if model_at is None and since("train") > 600:            # a failed training is retried, not repeated without end
        return "train"
    if w["unscored"] and since("score") > last.get("score_took", 0) * 2 and w["waiting"] != last.get("stuck"):
        return "score"
    if since("score") >= cfg["interval"] or w.get("context", 0) > last.get("score", 0):      # somebody said what a machine is worth
        return "score"
    if model_at is not None and now - model_at >= RETRAIN_EVERY_S and since("train") >= RETRAIN_EVERY_S and w["labels"](model_at) >= cfg["labels"]:
        return "train"
    if cfg["predict_h"] and w["cves"] and since("exploit-predict") >= (
            cfg["predict_h"] * 3600 if not w["unpredicted"] else PREDICT_RETRY_S if w["unpredicted"] == last.get("unpredictable") else PREDICT_NEW_S):
        return "exploit-predict"
    return None


def beat(pg, detail: dict) -> None:
    try:
        pg.execute("CREATE TABLE IF NOT EXISTS heartbeats (name text PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), detail jsonb NOT NULL DEFAULT '{}')")
        pg.execute("INSERT INTO heartbeats (name, at, detail) VALUES ('scoring', now(), %s) ON CONFLICT (name) DO UPDATE SET at = now(), detail = EXCLUDED.detail",
                   (json.dumps(detail),))
    except psycopg.Error as e:
        log.warning("heartbeat not written: %s", e)


def serve(dsn: str, meta: Path) -> None:
    cfg = {"interval": _env("RISK_INTERVAL", 180), "labels": _env("RISK_RETRAIN_LABELS", 10), "predict_h": _env("RISK_PREDICT_HOURS", 24)}
    every = max(1, _env("RISK_LOOK_SEC", 5))
    last: dict = {}
    jobs: dict = {}
    log.info("scoring by itself: a look every %d s, a full pass every %d s", every, cfg["interval"])
    while True:
        try:
            with psycopg.connect(dsn, autocommit=True, row_factory=dict_row, connect_timeout=5) as pg:
                w = look(pg)
                job = due(w, time.time(), last, _model_at(meta), cfg)
                beat(pg, {"every_s": every, "unscored": w["unscored"], "model": _model_at(meta) is not None, "jobs": jobs})
        except psycopg.Error as e:
            log.warning("the database did not answer (%s); trying again", str(e).strip().splitlines()[0] if str(e).strip() else type(e).__name__)
            job = None
        if job:
            started = last[job] = time.time()
            r = subprocess.run([sys.executable, str(HERE / "run.py"), job], cwd=HERE)
            took = round(time.time() - started, 1)
            jobs[job] = {"at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "took_s": took, "ok": r.returncode == 0}
            if r.returncode:
                log.error("%s ended with code %d after %.1f s", job, r.returncode, took)
            if job == "score":
                last["score_took"] = took
                # The same findings still without a score after a pass: ask again at the next full pass,
                # not every five seconds. A finding that came in during the pass is a different list.
                try:
                    with psycopg.connect(dsn, autocommit=True, row_factory=dict_row, connect_timeout=5) as pg:
                        last["stuck"] = w["waiting"] if look(pg)["waiting"] == w["waiting"] else None
                except psycopg.Error:
                    last["stuck"] = None
            if job == "exploit-predict":
                try:
                    with psycopg.connect(dsn, autocommit=True, row_factory=dict_row, connect_timeout=5) as pg:
                        last["unpredictable"] = look(pg)["unpredicted"]
                except psycopg.Error:
                    pass
            if job == "train":
                last.pop("score", None)          # the new model scores everything again
            continue
        time.sleep(every)
