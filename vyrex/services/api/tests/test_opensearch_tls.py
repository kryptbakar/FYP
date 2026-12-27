"""NFR-SEC-06: the API's OpenSearch calls verify the cluster CA when one is configured, send the
configured credentials, and never disable verification."""
import base64
import os
import ssl

from app.config import Settings

CA = next((p for p in ("/etc/ssl/certs/ca-certificates.crt", ssl.get_default_verify_paths().cafile, "/etc/ssl/cert.pem") if p and os.path.exists(p)), "")


def test_without_a_ca_httpx_uses_the_system_store():
    s = Settings(opensearch_ca_file="", opensearch_user="")
    assert s.opensearch_verify is True and s.opensearch_auth is None and s.opensearch_headers() == {}


def test_a_ca_file_gives_a_verifying_context_for_httpx_and_urllib():
    s = Settings(opensearch_ca_file=CA)
    for ctx in (s.opensearch_verify, s.opensearch_ssl_context()):
        assert isinstance(ctx, ssl.SSLContext)
        assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
        assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_credentials_become_basic_auth():
    s = Settings(opensearch_user="soc", opensearch_password="p:w")
    assert s.opensearch_auth == ("soc", "p:w")
    assert s.opensearch_headers() == {"Authorization": "Basic " + base64.b64encode(b"soc:p:w").decode()}
