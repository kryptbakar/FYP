"""Joining labels to system verdicts (eval/case_keys.py), written as the failures it prevents.

The demo database was reseeded after the 2026-08-29 corpus was frozen; Postgres handed the
same ids to different findings (case 1 = openssl, finding 1 today = xz). A join by raw id
scores a label against a verdict about something else, and nothing in the numbers shows it.
"""
from __future__ import annotations

import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import case_keys as K  # noqa: E402

CORPUS = {
    "1": {"case_id": "1", "title": "CVE-2023-0286 in openssl 3.0.2-0ubuntu1.15", "asset_id": "host-lab-01"},
    "2": {"case_id": "2", "title": "CVE-2023-4911 in libc6 2.36-9+deb12u3", "asset_id": "scan-target-01"},
    "9": {"case_id": "9", "title": "gone", "asset_id": "x"},
}


def test_a_reused_id_is_never_joined_to_a_different_finding():
    today = [{"id": "1", "fingerprint": "f-xz", "title": "CVE-2024-3094 in liblzma5 5.6.0-0.2",
              "asset_id": "scan-target-01"},
             {"id": "2", "fingerprint": "f-glibc", "title": "CVE-2023-4911 in libc6 2.36-9+deb12u3",
              "asset_id": "scan-target-01"}]
    mapping, unresolved = K.resolve(CORPUS, today)
    assert mapping == {"2": "2"}, "only the case that is provably the same finding"
    assert "different finding" in unresolved["1"]
    assert "not in the database" in unresolved["9"]
    verdicts = {"1": {"disposition": "ESCALATE"}, "2": {"disposition": "MONITOR"}}
    assert K.remap(verdicts, mapping) == {"2": {"disposition": "MONITOR"}}, \
        "the xz verdict must not become case 1's (openssl) verdict"


def test_the_same_title_on_another_asset_is_not_the_same_finding():
    today = [{"id": "1", "fingerprint": "f", "title": CORPUS["1"]["title"], "asset_id": "another-host"}]
    _, unresolved = K.resolve({"1": CORPUS["1"]}, today)
    assert "1" in unresolved


def test_case_key_survives_a_reseed_that_changed_every_id():
    corpus = {"1": {**CORPUS["1"], "case_key": "f-openssl"}}
    today = [{"id": "77", "fingerprint": "f-openssl", "title": "renamed?", "asset_id": "host-lab-01"},
             {"id": "1", "fingerprint": "f-xz", "title": "CVE-2024-3094 ...", "asset_id": "scan-target-01"}]
    mapping, unresolved = K.resolve(corpus, today)
    assert mapping == {"77": "1"} and not unresolved
    assert K.resolve({"1": {**CORPUS["1"], "case_key": "f-missing"}}, today)[1]["1"].startswith("no finding")


def test_the_corpus_is_found_from_any_label_file_name(tmp_path, monkeypatch):
    monkeypatch.setattr(K, "HERE", tmp_path)
    (tmp_path / "cases").mkdir()
    (tmp_path / "cases" / "cases-20260829T102410Z.csv").write_text("case_id,title,asset_id\n")
    for name in ("labels-20260829T102410Z.csv", "labels-20260829T102410Z-AB.csv",
                 "advisor-20260829T102410Z-XY.csv", "ai-draft-labels-20260829T102410Z.csv"):
        assert K.corpus_for(pathlib.Path(name)).name == "cases-20260829T102410Z.csv"
    with pytest.raises(FileNotFoundError):
        K.corpus_for(pathlib.Path("labels-20250101T000000Z.csv"))
    with pytest.raises(ValueError):
        K.corpus_for(pathlib.Path("labels.csv"))


def test_label_files_from_different_corpora_are_not_compared():
    K.same_corpus(pathlib.Path("labels-20260829T102410Z-AB.csv"), pathlib.Path("advisor-20260829T102410Z-XY.csv"))
    K.same_corpus(pathlib.Path("labels-20260829T102410Z-AB.csv"), None)
    with pytest.raises(ValueError):
        K.same_corpus(pathlib.Path("labels-20260829T102410Z.csv"), pathlib.Path("advisor-20260828T193136Z.csv"))
