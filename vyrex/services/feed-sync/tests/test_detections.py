"""D3: detection content per CVE (detections.py) and its loader (db.replace_detections)."""
from __future__ import annotations

import io
import tarfile

import detections as D

ET_RULES = r'''
alert http any any -> $HOME_NET any (msg:"ET EXPLOIT Apache log4j RCE Attempt (CVE-2021-44228)"; content:"jndi"; reference:cve,2021-44228; classtype:attempted-admin; sid:2034647; rev:3;)
# alert http any any -> any any (msg:"ET WEB_SPECIFIC_APPS Old Thing"; reference:cve,CVE-2010-0001; sid:2010001; rev:1;)
alert tcp any any -> any any (msg:"ET POLICY nothing about cves"; sid:2000001; rev:1;)
alert http any any -> any any (msg:"ET EXPLOIT two refs"; reference:cve,2023-1111; reference:cve,2023-22222; reference:url,example.org; sid:2040000; rev:1;)
alert http any any -> any any (msg:"ET EXPLOIT no sid CVE-2024-0001";)
'''


def _by(rows, cve):
    return [r for r in rows if r["cve_id"] == cve]


def test_suricata_references_msg_ids_and_disabled_rules():
    rows = D.parse_suricata_rules(ET_RULES, "et-open", deployed=False)
    log4j = _by(rows, "CVE-2021-44228")
    assert len(log4j) == 1, "reference and msg naming the same CVE give ONE row per sid"
    assert log4j[0]["ref"] == "sid:2034647" and log4j[0]["kind"] == "network" and log4j[0]["enabled"]
    old = _by(rows, "CVE-2010-0001")
    assert old and old[0]["enabled"] is False, "a commented-out rule never fires: enabled = false"
    assert {r["cve_id"] for r in rows if r["ref"] == "sid:2040000"} == {"CVE-2023-1111", "CVE-2023-22222"}
    assert not _by(rows, "CVE-2024-0001"), "a line with no sid is not a loadable rule"


SIGMA = """title: Log4Shell exploitation attempt
id: 7b9a3c3e-1111-2222-3333-444455556666
status: test
description: Mentions CVE-1999-0001 in prose, which is not a tag
references:
    - https://nvd.nist.gov/vuln/detail/CVE-2000-0002
tags:
    - attack.initial-access
    - cve.2021-44228
    - cve.2021.45046
logsource:
    category: webserver
detection:
    condition: selection
"""


def test_sigma_counts_tags_and_path_not_prose():
    rows = D.parse_sigma_rule(SIGMA, "rules-emerging-threats/2021/Exploits/CVE-2021-44832/x.yml",
                              "sigmahq", deployed=False)
    assert {r["cve_id"] for r in rows} == {"CVE-2021-44228", "CVE-2021-45046", "CVE-2021-44832"}
    assert all(r["ref"] == "7b9a3c3e-1111-2222-3333-444455556666" and r["kind"] == "host-log" for r in rows)
    assert rows[0]["title"] == "Log4Shell exploitation attempt"
    deprecated = D.parse_sigma_rule(SIGMA.replace("status: test", "status: deprecated"), "rules/x.yml",
                                    "sigmahq", deployed=False)
    assert deprecated and not any(r["enabled"] for r in deprecated)


def test_nuclei_templates_are_probes_keyed_by_file_name():
    rows = D.parse_nuclei_paths(["nuclei-templates-main/http/cves/2021/CVE-2021-44228.yaml",
                                 "nuclei-templates-main/network/cves/2020/cve-2020-1938.yaml",
                                 "nuclei-templates-main/http/misconfiguration/x.yaml"])
    assert {r["cve_id"] for r in rows} == {"CVE-2021-44228", "CVE-2020-1938"}
    assert all(r["kind"] == "scanner" and not r["deployed"] for r in rows)
    assert _by(rows, "CVE-2020-1938")[0]["title"] == "network"


def _tgz(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_archives_are_parsed_in_memory_and_deprecated_sigma_is_skipped():
    et = D.parse_et_archive(_tgz({"rules/emerging-exploit.rules": ET_RULES, "rules/README": "x"}))
    assert _by(et, "CVE-2021-44228")
    sig = D.parse_sigma_archive(_tgz({"sigma-master/rules/web/a.yml": SIGMA,
                                      "sigma-master/deprecated/web/b.yml": SIGMA.replace("44228", "99999")}))
    assert _by(sig, "CVE-2021-44228") and not _by(sig, "CVE-2021-99999")


def test_deployed_scan_reads_the_mounted_rule_folders(tmp_path):
    (tmp_path / "suricata").mkdir()
    (tmp_path / "sigma").mkdir()
    (tmp_path / "suricata" / "local.rules").write_text(ET_RULES)
    (tmp_path / "sigma" / "rule.yml").write_text(SIGMA)
    rows = D.scan_deployed(tmp_path)
    assert all(r["deployed"] for r in rows)
    assert {r["source"] for r in _by(rows, "CVE-2021-44228")} == {"suricata:local.rules", "sigma:rule.yml"}
    assert D.scan_deployed(tmp_path / "missing") == []


class _Cur:
    def __init__(self, store):
        self.store = store

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=()):
        if "source = %s AND NOT deployed" in sql:
            self.store[:] = [r for r in self.store if not (r[1] == params[0] and not r[4])]
        elif "WHERE deployed" in sql:
            self.store[:] = [r for r in self.store if not r[4]]

    def copy(self, sql):
        store = self.store

        class _Copy:
            def __enter__(s):
                return s

            def __exit__(s, *a):
                return False

            def write_row(s, row):
                store.append(row)
        return _Copy()


class _Conn:
    def __init__(self, store):
        self.store = store

    def transaction(self):
        return self._Tx()

    class _Tx:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def cursor(self):
        return _Cur(self.store)


def test_a_failed_source_keeps_its_previous_snapshot_and_deployed_is_replaced_whole():
    import db
    row = lambda cve, src, dep=False: D._row(cve, src, "r", "network", dep)  # noqa: E731
    store = [tuple(r.values()) for r in (row("CVE-1", "et-open"), row("CVE-2", "nuclei"),
                                         row("CVE-3", "suricata:local.rules", True))]
    # this run fetched only nuclei (et-open failed) and found no deployed CVE references
    n = db.replace_detections(_Conn(store), {"nuclei": [row("CVE-9", "nuclei")]}, deployed=[])
    cves = {r[0] for r in store}
    assert n == 1 and cves == {"CVE-1", "CVE-9"}, "et-open kept; nuclei replaced; deployed emptied"
    db.replace_detections(_Conn(store), {}, deployed=None)
    assert {r[0] for r in store} == {"CVE-1", "CVE-9"}, "nothing mounted: deployed set left as it was"


def test_archive_download_retries_a_dropped_transfer_but_not_a_404(monkeypatch):
    import httpx
    import pytest

    import fetchers
    monkeypatch.setattr(fetchers.time, "sleep", lambda s: None)
    calls = {"n": 0}

    def flaky(request):
        calls["n"] += 1
        if calls["n"] < 3:
            raise httpx.RemoteProtocolError("incomplete chunked read")
        return httpx.Response(200, content=b"archive")
    assert fetchers.get_archive(httpx.Client(transport=httpx.MockTransport(flaky)), "https://x/a.tgz") == b"archive"
    assert calls["n"] == 3
    gone = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404)))
    with pytest.raises(httpx.HTTPStatusError):
        fetchers.get_archive(gone, "https://x/missing.tgz")
