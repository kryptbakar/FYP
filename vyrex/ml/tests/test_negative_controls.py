"""Fusion negative controls (survey section X-E): what fusion must not merge or corroborate."""
import ast
import hashlib
import pathlib

import negative_controls as nc

DOMAINS = pathlib.Path(__file__).resolve().parents[2] / "services" / "enrichment" / "domains.py"


def _producer_recipe():
    """Load _fp and _observable_key from the enrichment source without importing the module
    (it needs the matcher package): the controls are only valid if their keys are exactly
    the keys the producers write."""
    tree = ast.parse(DOMAINS.read_text(encoding="utf-8"))
    defs = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in ("_fp", "_observable_key")]
    assert len(defs) == 2
    ns = {"hashlib": hashlib, "Any": object}
    exec(compile(ast.Module(body=defs, type_ignores=[]), str(DOMAINS), "exec"), ns)
    return ns["_observable_key"]


def test_observable_key_matches_the_producers():
    prod = _producer_recipe()
    for args in [("web-01", "203.0.113.45", 4444), ("web-02", "203.0.113.45", None), ("h", None, 80)]:
        assert nc.observable_key(*args) == prod(*args)


def test_controls_cover_all_three_families():
    fams = {c["family"] for c in nc.controls()}
    assert fams == {"coincidental", "near-miss", "adversarial"}
    assert all(len(c["findings"]) >= 2 for c in nc.controls())


def test_exact_keys_never_merge_coincidental_or_near_miss():
    rows = [r for r in nc.score(nc.controls()) if r["family"] != "adversarial"]
    assert rows and not any(r["spurious_incident"] or r["spurious_corroboration"] for r in rows)


def test_adversarial_corroboration_is_reported_not_hidden():
    """Exact keys say WHAT was observed, not WHO independently observed it. Both adversarial
    controls merge correctly (one real issue). Under the count-based weight both also counted
    two agreeing tools. The dependence discount (reliability.SOURCE_OF) fixes 'two parsers,
    one record'; the attacker-written log line still passes, because the endpoint agent and a
    host-log rule ARE different sources, and only the content of the log line was forged.
    Pinned, so a further fix shows up as a changed number, not a silent one."""
    rows = {r["name"]: r for r in nc.score(nc.controls()) if r["family"] == "adversarial"}
    assert all(r["merged"] and not r["spurious_incident"] for r in rows.values())
    assert rows["attacker-written log line"]["spurious_corroboration"] is True
    assert rows["two parsers, one record"]["spurious_corroboration"] is False


def test_markdown_states_the_rates():
    md = nc.to_markdown(nc.score(nc.controls()))
    assert "| adversarial | 2 | 0/2 | 1/2 |" in md
    assert "| coincidental | 3 | 0/3 | 0/3 |" in md
