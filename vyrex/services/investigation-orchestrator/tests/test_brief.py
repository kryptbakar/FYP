"""Facts and next steps come from the evidence, not from the model (orchestrator/brief.py)."""
from orchestrator import brief
from orchestrator.models import Evidence, SourceType


def ev(cid, st, **p):
    return Evidence.create(cid, st, f"x:{cid}", p)


DECOY = ev("F1", SourceType.FINDING, id="5", title="Sigma: Decoy File Touched [/opt/billing/.env]", severity="CRITICAL",
           asset_id="web-01", source_tool="sigma", attack="T1552.001", cve_id=None, kev="False")
SEEN = {"actor": {"user": "root", "login_user": "alice", "exe": "/usr/bin/cat", "path": "/opt/billing/.env"}, "matches": 2,
        "last_event_at": "2026-12-26T21:45:57.067940+00:00"}
BARE = ev("A1", SourceType.ASSET, host_id="web-01", criticality="0.5")


def test_the_facts_an_analyst_needs_first():
    b = brief.write([DECOY, BARE], SEEN)
    text = " ".join(f["text"] for f in b["facts"])
    assert "Decoy File Touched [/opt/billing/.env] on web-01, critical, reported by a detection rule." in text
    assert "It happened at 2026-12-26 21:45:57 UTC, by alice, with /usr/bin/cat, 2 times." in text
    assert all(f["citation_ids"] for f in b["facts"])
    assert any("reached from the internet" in g for g in b["gaps"]), "what nobody recorded is a gap, not a guess"
    assert "/opt/billing/.env" in b["next_steps"][0] and "passwords" in b["next_steps"][-1]


def test_steps_follow_the_kind_of_event():
    c2 = ev("F1", SourceType.FINDING, title="Suspicious outbound traffic to port 4444", severity="HIGH", asset_id="db-1", source_tool="agent", attack="T1071.001")
    b = brief.write([c2, BARE], {"remote_ip": "203.0.113.45", "remote_port": 4444})
    assert any("block of 203.0.113.45 on db-1" in s for s in b["next_steps"])
    several = brief.write([c2, BARE], {"sample_remote_ips": ["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"], "remote_port": 4444})
    assert "and 1 more, port 4444" in " ".join(f["text"] for f in several["facts"]) and "those addresses" in several["next_steps"][0]
    hole = ev("F1", SourceType.FINDING, title="openssl", severity="HIGH", asset_id="db-1", source_tool="trivy", cve_id="CVE-2023-0286", kev="True", attack="T1190")
    b = brief.write([hole, BARE])
    assert "CVE-2023-0286" in b["next_steps"][0] and any("CISA" in f["text"] for f in b["facts"])


def test_what_is_not_known_is_not_written():
    b = brief.write([ev("F1", SourceType.FINDING, title="x", severity=None, asset_id=None, source_tool=None)], None)
    text = " ".join(f["text"] for f in b["facts"]) + " ".join(b["next_steps"])
    assert "None" not in text and "{" not in text and b["next_steps"]
    assert brief.write([])["gaps"]


def test_when_the_rules_had_to_raise_the_verdict_the_severity_is_not_the_models_either():
    low = {"recommended_severity": "LOW", "recommended_next_steps": ["Gather more information"], "rubric_check": {"floor_applied": True}}
    out = brief.apply(low, [DECOY, BARE], SEEN)
    assert out["recommended_severity"] == "CRITICAL" and out["recommended_next_steps"][-1] == "Gather more information"
    out = brief.apply(low | {"rubric_check": {"floor_applied": False}}, [DECOY, BARE], SEEN)
    assert out["recommended_severity"] == "LOW", "where the model decided, its words stay"
