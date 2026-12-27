"""NFR-SEC-06: the workers' OpenSearch client verifies TLS when a CA is given, and never
switches verification off. It used to be hard-coded to http:// with no credentials, so the
chart's https OpenSearch could not have been written to."""
from __future__ import annotations

import importlib
import ssl
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import storage as S  # noqa: E402

CA = next((p for p in ("/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem") if Path(p).exists()), "")


def test_a_ca_file_gives_a_verifying_tls_context():
    st = S.Storage("dbname=x", "https://os:9200", "idx", ca_file=CA, auth=("soc", "pw"))
    assert isinstance(st._verify, ssl.SSLContext)
    assert st._verify.verify_mode == ssl.CERT_REQUIRED and st._verify.check_hostname
    assert st._verify.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert st._auth == ("soc", "pw")


def test_without_a_ca_the_system_store_is_used_never_no_verification():
    st = S.Storage("dbname=x", "http://os:9200", "idx")
    assert st._verify is True and st._auth is None


def test_scheme_ca_and_credentials_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("OPENSEARCH_SCHEME", "https")
    monkeypatch.setenv("OPENSEARCH_HOST", "soc-opensearch")
    monkeypatch.setenv("OPENSEARCH_PORT", "9200")
    monkeypatch.delenv("OPENSEARCH_PORT_INTERNAL", raising=False)
    monkeypatch.setenv("OPENSEARCH_CA_FILE", CA)
    monkeypatch.setenv("OPENSEARCH_USER", "soc")
    monkeypatch.setenv("OPENSEARCH_PASSWORD", "pw")
    import worker as W
    W = importlib.reload(W)
    try:
        assert W.OS_URL == "https://soc-opensearch:9200"
        assert W.OS_CA_FILE == CA and W.OS_AUTH == ("soc", "pw")
    finally:
        for k in ("OPENSEARCH_SCHEME", "OPENSEARCH_HOST", "OPENSEARCH_PORT", "OPENSEARCH_CA_FILE",
                  "OPENSEARCH_USER", "OPENSEARCH_PASSWORD"):
            monkeypatch.delenv(k, raising=False)
        importlib.reload(W)


def test_compose_defaults_are_unchanged(monkeypatch):
    for k in ("OPENSEARCH_SCHEME", "OPENSEARCH_HOST", "OPENSEARCH_PORT", "OPENSEARCH_PORT_INTERNAL",
              "OPENSEARCH_CA_FILE", "OPENSEARCH_USER"):
        monkeypatch.delenv(k, raising=False)
    import worker as W
    W = importlib.reload(W)
    assert W.OS_URL == "http://opensearch:9200" and W.OS_CA_FILE == "" and W.OS_AUTH is None
