"""Sigma evaluator: compile Sigma rules to OpenSearch queries, run them against the telemetry
index, and turn the hits into findings (source_tool=sigma).

Rules load recursively from `rules/` (SIGMA_RULES_DIR):
- `rules/sigmahq/`: unmodified SigmaHQ Linux rules from a pinned release (DRL 1.1, see its
  README);
- `rules/vyrex/`: VYREX's own rules.
pySigma compiles every rule through sigma_pipeline.py, which maps the Sigma Linux taxonomy
onto agent telemetry. A rule that cannot be compiled is listed as unsupported, with the
reason. A rule's own `x_opensearch_query` is used only if pySigma fails on it.

Each run makes one finding per host, rule and subject. The subject is the matched command line,
file path or network peer, so two different commands caught by one rule stay two findings.
Every finding keeps the first and last matching event times as evidence, so time to detect can
be measured (NFR-VAL-02, `make attack-sim`).
"""
from __future__ import annotations

import logging
import os
import re
from functools import lru_cache
from pathlib import Path

import httpx
import yaml

import db
import sigma_pipeline as sp

log = logging.getLogger("intel.sigma")
RULES_DIR = Path(os.getenv("SIGMA_RULES_DIR") or Path(__file__).parent / "rules")
_LEVELS = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}
_SUBJECTS_PER_HOST = 20


def index_name() -> str:
    return os.getenv("SIGMA_INDEX") or "telemetry-v1"


@lru_cache(maxsize=1)
def _backend():
    from sigma.backends.opensearch import OpensearchLuceneBackend
    return OpensearchLuceneBackend(processing_pipeline=sp.pipeline())


def compile_rule(text: str) -> tuple[list[str] | None, str]:
    """(queries, mode): mode is "pysigma", "fallback", or "unsupported: <reason>"."""
    from sigma.collection import SigmaCollection
    try:
        return list(_backend().convert(SigmaCollection.from_yaml(text))), "pysigma"
    except Exception as e:  # noqa: BLE001 - one rule must not stop the rest
        reason = f"{type(e).__name__}: {e}".splitlines()[0][:200]
    meta = yaml.safe_load(text) or {}
    fb = meta.get("x_opensearch_query")
    if fb:
        return [fb], "fallback"
    missing = sp.unsupported_fields(meta)
    return None, "unsupported: " + (f"needs {', '.join(missing)}" if missing else reason)


def _technique(tags: list[str]) -> str | None:
    for t in tags or []:
        t = str(t).lower()
        if t.startswith("attack.t") and t[8:9].isdigit():
            return t.split(".", 1)[1].upper()
    return None


@lru_cache(maxsize=4)
def _load(root: str, stamp: float) -> tuple[tuple[dict, ...], dict]:
    rules, stats = [], {"pysigma": 0, "fallback": 0, "unsupported": 0}
    for rf in sorted(Path(root).rglob("*.yml")):
        text = rf.read_text()
        meta = yaml.safe_load(text) or {}
        queries, mode = compile_rule(text)
        stats[mode.split(":")[0]] += 1
        rel = rf.relative_to(root).as_posix()
        if not queries:
            log.info("sigma: %s not run (%s)", rel, mode)
            continue
        domain, subject = sp.domain_and_subject(meta)
        rules.append({"file": rel, "meta": meta, "queries": queries, "mode": mode,
                      "domain": domain, "subject": subject,
                      "source": rel.split("/", 1)[0]})
    return tuple(rules), stats


def load_rules(root: Path = RULES_DIR) -> tuple[tuple[dict, ...], dict]:
    """Compiled rules and per-mode counts; recompiled only when a rule file changes."""
    files = list(Path(root).rglob("*.yml"))
    stamp = max((f.stat().st_mtime for f in files), default=0.0) + len(files)
    return _load(str(root), stamp)


_TYPES: dict[tuple[str, str], dict] = {}


def _field_types(os_url: str, index: str) -> dict:
    """The index's payload field mappings; only a successful lookup is cached."""
    key = (os_url, index)
    if key not in _TYPES:
        try:
            r = httpx.get(f"{os_url}/{index}/_mapping", timeout=10)
            r.raise_for_status()
            _TYPES[key] = next(iter(r.json().values()))["mappings"]["properties"]["payload"]["properties"]
        except Exception:  # noqa: BLE001 - no index yet, or no payload yet: ask again next time
            return {}
    return _TYPES[key]


def agg_field(os_url: str, index: str, field: str) -> str:
    """The aggregatable form of a payload field: itself if keyword/ip/number, else .keyword
    (an index created before item 49 maps command lines as dynamic text)."""
    name = field.split(".", 1)[1]
    p = _field_types(os_url, index).get(name)
    if p and p.get("type") == "text" and "keyword" in (p.get("fields") or {}):
        return field + ".keyword"
    return field


def adapt_query(os_url: str, index: str, query: str) -> str:
    """On an index created before item 49, detection fields are dynamic text with a .keyword
    subfield; point the query at .keyword so wildcards match whole values (values over 256
    characters are not indexed there; a new index maps them as keywords up to 8191)."""
    types = _field_types(os_url, index)

    def sub(m: re.Match) -> str:
        p = types.get(m.group(1)) or {}
        return m.group(0) + (".keyword" if p.get("type") == "text" and "keyword" in (p.get("fields") or {}) else "")
    return re.sub(r"(?<![\\\w.])payload\.(" + "|".join(sp.KEYWORD_FIELDS) + r")(?=:)", sub, query)


def search_body(query: str, subject_field: str, network: bool, lookback: str | None,
                port_field: str = "payload.remote_port") -> dict:
    flt = [{"range": {"collected_at": {"gte": f"now-{lookback}"}}}] if lookback else []
    sub = {"first": {"min": {"field": "collected_at"}}, "last": {"max": {"field": "collected_at"}},
           "first_ingested": {"min": {"field": "ingested_at"}},
           "sample": {"top_hits": {"size": 1, "sort": [{"collected_at": "asc"}],
                                   "_source": ["event_id", "kind", "payload"]}}}
    terms = {"field": subject_field, "size": _SUBJECTS_PER_HOST}
    if network:
        sub["by_port"] = {"terms": {"field": port_field, "size": 10}}
    else:
        terms["missing"] = "(none)"  # a match without the subject field is still a finding
    return {"size": 0,
            "query": {"bool": {"must": [{"query_string": {"query": query}}], "filter": flt}},
            "aggs": {"by_host": {"terms": {"field": "host.host_id", "size": 100},
                                 "aggs": {"by_subj": {"terms": terms, "aggs": sub}}}}}


def findings_from(rule: dict, query: str, aggs: dict) -> list[dict]:
    """Findings for one rule query from its aggregation result (pure; unit-tested)."""
    meta = rule["meta"]
    level = str(meta.get("level") or "medium").upper()
    sev = level if level in _LEVELS else "MEDIUM"
    sev = "INFO" if sev == "INFORMATIONAL" else sev
    rid = f"sigma.{str(meta.get('id', rule['file']))[:8]}"
    network = rule["subject"] == "payload.remote_ip"
    out = []
    for b in aggs.get("by_host", {}).get("buckets", []):
        asset = b["key"]
        for s in b.get("by_subj", {}).get("buckets", []):
            subj = str(s.get("key_as_string", s["key"]))
            port = ((s.get("by_port") or {}).get("buckets") or [{}])[0].get("key") if network else None
            hits = (s.get("sample") or {}).get("hits", {}).get("hits") or [{}]
            sample = hits[0].get("_source") or {}
            short = subj if len(subj) <= 80 else subj[:77] + "..."
            ev = {"sigma_query": query, "mode": rule["mode"], "rule_file": rule["file"],
                  "rule_source": rule["source"], "matches": s["doc_count"], "level": level,
                  "subject": subj[:2000],
                  "first_event_at": (s.get("first") or {}).get("value_as_string"),
                  "last_event_at": (s.get("last") or {}).get("value_as_string"),
                  "first_ingested_at": (s.get("first_ingested") or {}).get("value_as_string"),
                  "event_id": sample.get("event_id")}
            if network:
                ev.update(remote_ip=subj, remote_port=port)
            out.append({
                "asset_id": asset, "domain": rule["domain"], "rule_id": rid,
                "title": f"Sigma: {meta.get('title')}" + (f" ({subj}:{port})" if network else f" [{short}]"),
                "description": meta.get("description"), "severity": sev,
                "source_tool": "sigma", "raw_ref": str(meta.get("id")),
                "dedup_key": db.fp(asset, "sigma", rid),
                "observable_key": db.observable_key(asset, subj, port) if network else None,
                "port": port,
                # Subject in the fingerprint: two peers / command lines stay two rows. Network
                # rules keep the pre-item-49 fingerprint, so existing findings are updated.
                "fingerprint": (db.fp("sigma", asset, "network", rid, subj, port) if network
                                else db.fp("sigma", asset, rule["domain"], rid, subj)),
                "attack": _technique(meta.get("tags", [])), "threat_intel": None,
                "evidence": ev,
            })
    return out


def run(pg, os_url: str, lookback: str | None = None) -> int:
    index = index_name()
    rules, stats = load_rules()
    log.info("sigma: %d rules compiled with pySigma, %d by fallback query, %d unsupported",
             stats["pysigma"], stats["fallback"], stats["unsupported"])
    created = 0
    for rule in rules:
        network = rule["subject"] == "payload.remote_ip"
        subj_field = agg_field(os_url, index, rule["subject"])
        for q in rule["queries"]:
            body = search_body(adapt_query(os_url, index, q), subj_field, network, lookback)
            r = httpx.post(f"{os_url}/{index}/_search", json=body, timeout=20)
            if r.status_code >= 300:
                log.warning("sigma query failed (%s): %s", rule["file"], r.text[:160])
                continue
            fs = findings_from(rule, q, r.json().get("aggregations", {}))
            for f in fs:
                db.ensure_asset(pg, f["asset_id"])
                db.upsert_finding(pg, f)
            if fs:
                log.info("sigma '%s' -> %d finding(s)", rule["meta"].get("title"), len(fs))
            created += len(fs)
    log.info("sigma: %d detection finding(s)", created)
    return created
