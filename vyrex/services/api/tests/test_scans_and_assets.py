"""Scanner reports people hand in, and what a machine is worth."""
from __future__ import annotations

import json
import uuid

import pytest
from fastapi import HTTPException
from test_duty import go, host, pytestmark, x  # noqa: F401

from app.routers import findings as F
from app.routers import scans as S

TRIVY = json.dumps({"SchemaVersion": 2, "ArtifactName": "shop:1", "Results": []})
HIT = json.dumps({"template-id": "t", "host": "http://web/"})


@pytest.mark.parametrize(("text", "tool", "n"), [(TRIVY, "trivy", None), (HIT, "nuclei", 1), (HIT + "\n\n" + HIT + "\n", "nuclei", 2),
                                                 (f"[{HIT}]", "nuclei", 1), ("[]", "nuclei", 0), ("\ufeff" + TRIVY, "trivy", None)])
def test_the_tool_is_told_from_the_file(text, tool, n):
    got, report = S.read_report(text)
    assert got == tool and (n is None or len(report) == n)


@pytest.mark.parametrize("text", ["{}", "hello", "[1]", HIT + "\n{", '{"Results": 3}', '"x"', "7"])
def test_another_file_is_refused_with_a_reason(text):
    with pytest.raises(ValueError, match="Trivy"):
        S.read_report(text)


def test_a_report_waits_for_enrichment_and_a_trivy_report_needs_a_machine(host):  # noqa: F811
    row = go(S.add_scan(S.ScanIn(report=TRIVY.replace("shop", "sh\\u0000op"), asset_id=host), who="ann"))
    try:
        mine = next(r for r in go(S.list_scans()) if r["id"] == row["id"])
        assert (mine["status"], mine["complete"], mine["uploaded_by"]) == ("waiting", True, "ann") and "report" not in mine
        assert not go(S.add_scan(S.ScanIn(report=HIT), who="ann")) is None
        assert x("SELECT complete FROM scan_imports ORDER BY id DESC LIMIT 1")[0]["complete"] is False     # Nuclei does not say what it did not look at
        for b in (S.ScanIn(report=TRIVY), S.ScanIn(report="[]")):
            with pytest.raises(HTTPException) as e:
                go(S.add_scan(b, who="ann"))
            assert e.value.status_code == 422
    finally:
        x("DELETE FROM scan_imports")


def test_only_what_is_sent_changes_and_null_takes_it_back(host):  # noqa: F811
    x("ALTER TABLE assets ADD COLUMN IF NOT EXISTS context_changed_at timestamptz")
    go(F.patch_asset(host, F.AssetPatch(internet_exposed=True, criticality=0.9), who="ann"))
    row = go(F.patch_asset(host, F.AssetPatch(owner_team="billing"), who="ann"))
    assert row["internet_exposed"] is True and float(row["criticality"]) == 0.9 and row["owner_team"] == "billing"
    assert go(F.patch_asset(host, F.AssetPatch(internet_exposed=None), who="ann"))["internet_exposed"] is None
    assert x("SELECT context_changed_at FROM assets WHERE host_id = %s", host)[0]["context_changed_at"]
    said = x("SELECT actor, record->'detail' AS detail FROM action_audit WHERE event = 'asset_context' AND record->'detail'->>'host' = %s ORDER BY seq", host)
    assert len(said) == 3 and said[0]["actor"] == "ann" and said[2]["detail"]["changed"] == {"internet_exposed": ["True", None]}


def test_an_unknown_machine_and_an_empty_change_are_refused(host):  # noqa: F811
    for h, body, code in ((f"no-{uuid.uuid4().hex}", F.AssetPatch(criticality=1), 404), (host, F.AssetPatch(), 422), (host, F.AssetPatch(criticality=None), 422)):
        with pytest.raises(HTTPException) as e:
            go(F.patch_asset(h, body, who="ann"))
        assert e.value.status_code == code
