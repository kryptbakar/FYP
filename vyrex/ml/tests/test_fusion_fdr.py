"""Permutation null + FDR for fusion clusters (survey Eq. 10-11)."""
import fusion_fdr as F


def test_benjamini_hochberg_by_hand():
    # m = 4, alpha .05: thresholds .0125 .025 .0375 .05. Sorted p .01 .02 .04 .30:
    # .01 <= .0125, .02 <= .025, .04 > .0375 -> r = 2.
    assert F.benjamini_hochberg([0.04, 0.01, 0.30, 0.02]) == [False, True, False, True]
    assert F.benjamini_hochberg([0.5, 0.9]) == [False, False]
    assert F.benjamini_hochberg([]) == []


def test_components_from_findings():
    assert F.components({"asset_id": "h", "evidence": {"remote_ip": "1.2.3.4", "remote_port": 4444}}) == \
        ("h", ("flow", "1.2.3.4", 4444))
    assert F.components({"asset_id": "h", "evidence": '{"remote_ip": "1.2.3.4"}'}) == ("h", ("flow", "1.2.3.4", None))
    assert F.components({"asset_id": "h", "cve_id": "CVE-1"}) == ("h", ("cve", "CVE-1"))
    assert F.components({"asset_id": None, "cve_id": "CVE-1"}) is None


def test_one_host_estate_cannot_validate_anything():
    """With every report on one host, a cross-tool match is certain under the null too."""
    rows = [("agent", "h", ("flow", "1.1.1.1", 1)), ("misp", "h", ("flow", "1.1.1.1", 1))]
    r = F.run(rows, B=99)[0]
    assert r["p"] == 1.0 and r["fdr_hat"] == 1.0 and not r["validated"] and not r["validated_bh"]


def test_same_source_tools_are_not_a_claim():
    rows = [("sigma", "h", ("flow", "1.1.1.1", 1)), ("wazuh", "h", ("flow", "1.1.1.1", 1))]
    assert F.run(rows, B=9) == []


def test_synthetic_estimate_matches_the_true_chance_count():
    rows, truth = F.synthetic()
    res = F.run(rows, B=199)
    chance = sum(r["key"] not in truth for r in res)
    est = next(r["expected_by_chance"] for r in res if r["T"] == 2)
    assert chance >= 1 and abs(est - chance) <= 2.5        # the null predicts the chance clusters
    # BH over the claimed clusters lets the chance coincidences through (selection effect)...
    assert sum(r["validated_bh"] and r["key"] not in truth for r in res) == chance
    # ...the selection-aware rule does not validate two-source clusters at this noise level.
    assert not any(r["validated"] for r in res if r["T"] == 2)


def test_live_check_matches_fusion_clusters():
    fs = [{"id": 1, "source_tool": "agent", "asset_id": "h", "evidence": {"remote_ip": "9.9.9.9", "remote_port": 1},
           "observable_key": "k", "dedup_key": "a"},
          {"id": 2, "source_tool": "misp", "asset_id": "h", "evidence": {"remote_ip": "9.9.9.9", "remote_port": 1},
           "observable_key": "k", "dedup_key": "b"}]
    rows, chk = F.from_findings(fs)
    assert len(rows) == 2 and chk["agree"] and chk["fusion_multi_source"] == 1
