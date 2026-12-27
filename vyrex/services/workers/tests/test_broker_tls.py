"""Broker TLS for the workers (deploy/nats/nats.conf requires it).

The workers read EVERY source's telemetry. Before, they connected in plaintext: their
password and each message they fetched were visible on the network (reproduced with
tcpdump). The real-broker checks are in deploy/nats/test_permissions.py; these are the
start-up rules.
"""
from __future__ import annotations

import asyncio
import ssl
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import worker as W  # noqa: E402


def test_production_refuses_to_start_without_broker_tls(monkeypatch):
    monkeypatch.setenv("SOC_ENV", "production")
    monkeypatch.delenv("NATS_CA_FILE", raising=False)
    with pytest.raises(SystemExit, match="NATS_CA_FILE"):
        asyncio.run(W.run())


def test_the_tls_context_verifies_chain_and_hostname(monkeypatch):
    monkeypatch.setenv("NATS_CA_FILE", next(p for p in ("/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem") if Path(p).exists()))
    ctx = W.nats_tls()["tls"]
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
