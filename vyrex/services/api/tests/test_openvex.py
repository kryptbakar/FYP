"""A2: per-host OpenVEX from runtime evidence (routers/vex.py).

The documents are validated against the official OpenVEX 0.2.0 JSON schema
(tests/data/openvex_json_schema_0.2.0.json, from github.com/openvex/spec), and the status
rules are pinned: affected only on observed loading, not_affected only after a full window.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from app.routers import vex as V

SCHEMA = json.loads((pathlib.Path(__file__).parent / "data" / "openvex_json_schema_0.2.0.json").read_text())
ASSET = {"host_id": "web-01", "os": "Debian GNU/Linux 12 (bookworm)"}


def _f(cve, pkg, tier=None, window=None, ghost=None, ver="1.0-1"):
    rt = {}
    if tier:
        rt = {"tier": tier, "comms": ["nginx"] if tier != "installed" else [], "ports": [443] if tier == "listening" else []}
    if window:
        rt["window"] = window
    if ghost:
        rt = {"ghost": True, "in_memory": "1.0-1", "on_disk": "1.0-2", "processes": [{"comm": "nginx"}]}
    return {"cve_id": cve, "package_name": pkg, "package_version": ver, "runtime_tier": tier,
            "evidence": {"runtime": rt} if rt else {}, "rule_id": f"runtime/ghost/{cve}" if ghost else cve}


FULL = {"days": 7, "snapshots": 168, "since": "2026-11-24T00:00:00+00:00", "loaded_in": 0}


def _doc():
    return V.document(ASSET, [
        _f("CVE-2024-0001", "libssl3", ghost=True),
        _f("CVE-2024-0002", "libssl3", tier="listening"),
        _f("CVE-2024-0003", "libxml2", tier="installed", window=FULL),
        _f("CVE-2024-0004", "libxml2", tier="installed", window={**FULL, "snapshots": 3}),
        _f("CVE-2024-0005", "bash"),
    ], min_snapshots=140)


def test_document_validates_against_the_openvex_schema():
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(_doc(), SCHEMA)


def test_statuses_follow_the_evidence():
    st = {s["vulnerability"]["name"]: s for s in _doc()["statements"]}
    assert st["CVE-2024-0001"]["status"] == "affected" and "still running" in st["CVE-2024-0001"]["impact_statement"]
    assert st["CVE-2024-0002"]["status"] == "affected" and "443" in st["CVE-2024-0002"]["impact_statement"]
    assert st["CVE-2024-0003"]["status"] == "not_affected"
    assert st["CVE-2024-0003"]["justification"] == "vulnerable_code_not_in_execute_path"
    assert "not proof" in st["CVE-2024-0003"]["impact_statement"]
    assert st["CVE-2024-0004"]["status"] == "under_investigation", "3 snapshots is not a window"
    assert st["CVE-2024-0005"]["status"] == "under_investigation", "not observed is not 'not affected'"
    assert all("action_statement" in s for s in st.values() if s["status"] == "affected")


def test_a_package_loaded_once_in_the_window_is_never_not_affected():
    s = V.statement(_f("CVE-1", "libxml2", tier="installed", window={**FULL, "loaded_in": 1}), ASSET["os"], 140)
    assert s["status"] == "under_investigation"


def test_purl():
    assert V.purl("Debian GNU/Linux 12", "libssl3", "3.0.9-1") == "pkg:deb/debian/libssl3@3.0.9-1"
    assert V.purl("Ubuntu 24.04", "libssl3", None) == "pkg:deb/ubuntu/libssl3"
    assert V.purl(None, "x", "1") == "pkg:generic/x@1"
