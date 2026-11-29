"""deploy/nats/nats.conf, enforced by a real nats-server (review fix D1.5).

Run by `scripts/test-live.sh nats`, which starts a THROWAWAY broker (`nats-probe`) with
this config and the test passwords below, and runs this file in the workers image (it has
nats-py and the worker's own code, so the workers' real JetStream calls are what is tested).

Before this config, every service shared one full-rights user: the sensor-bridge
credential could forge agent telemetry, read every source, and delete the stream. And the
link was plaintext: tcpdump on a throwaway broker showed each service's password in its
CONNECT line and every telemetry body. The broker now requires TLS; the test PKI is made
per run by test-live.sh (NATS_PROBE_CA, a wrong CA beside it).
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import ssl
import sys
import uuid

import nats
import pytest
from nats.js.api import AckPolicy, ConsumerConfig

sys.path.insert(0, "/repo/services/workers")

HOST = os.environ.get("NATS_PROBE_HOST", "")
CA = os.environ.get("NATS_PROBE_CA", "")
WRONG_CA = os.environ.get("NATS_PROBE_WRONG_CA", "")
pytestmark = pytest.mark.skipif(HOST != "nats-probe" or not CA, reason="needs the throwaway nats-probe broker")
# The services' own helper builds the TLS context, so this is what they really do.
os.environ.setdefault("NATS_CA_FILE", CA)

PW = {"op": "probe-op-pw", "ingest-edge": "probe-edge-pw", "workers": "probe-workers-pw",
      "sensor-bridge": "probe-sensor-pw", "wazuh-bridge": "probe-wazuh-pw"}
INBOX = {"ingest-edge": "_INBOX_edge", "workers": "_INBOX_workers",
         "sensor-bridge": "_INBOX_sensor", "wazuh-bridge": "_INBOX_wazuh"}


def url(user):
    return f"tls://{user}:{PW[user]}@{HOST}:4222"


async def _connect(user, **opts):
    import worker as W
    errors = []

    async def cb(e):
        errors.append(str(e))
    if "tls" not in opts:
        opts.update(W.nats_tls())          # the services' own TLS helper
    nc = await nats.connect(url(user), inbox_prefix=INBOX.get(user, "_INBOX").encode(),
                            error_cb=cb, max_reconnect_attempts=0, connect_timeout=3, **opts)
    return nc, errors


async def _publish(user, subject) -> bool:
    """True if JetStream stored it (i.e. the user may publish there)."""
    nc, _ = await _connect(user)
    try:
        await nc.jetstream().publish(subject, b'{"kind":"probe"}', timeout=2)
        return True
    except Exception:  # noqa: BLE001  (a denied publish gets no ack)
        return False
    finally:
        await nc.close()


async def _subscribe(user, subject) -> bool:
    nc, errors = await _connect(user)
    try:
        await nc.subscribe(subject)
        await nc.flush()
        await asyncio.sleep(0.4)
        return not any("permissions violation" in e for e in errors)
    finally:
        await nc.close()


async def _js_call(user, fn) -> bool:
    nc, _ = await _connect(user)
    try:
        await asyncio.wait_for(fn(nc.jetstream()), 3)
        return True
    except Exception:  # noqa: BLE001
        return False
    finally:
        await nc.close()


def run(coro):
    return asyncio.run(coro)


@pytest.fixture(scope="module", autouse=True)
def _stream():
    import worker as W

    async def setup():
        nc, _ = await _connect("workers")
        await W.ensure_stream(nc.jetstream())
        await nc.close()
    run(setup())


# --------------------------------------------------------------- producers ----
@pytest.mark.parametrize("user,subject,allowed", [
    ("ingest-edge", "telemetry.v1.system_info", True),
    ("ingest-edge", "telemetry.v1.ids_alert", True),            # edge carries every agent kind
    ("sensor-bridge", "telemetry.v1.ids_alert", True),
    ("sensor-bridge", "telemetry.v1.traffic_metadata", True),
    ("sensor-bridge", "telemetry.v1.runtime_alert", True),
    ("sensor-bridge", "telemetry.v1.system_info", False),       # forged agent telemetry
    ("sensor-bridge", "telemetry.v1.fim_event", False),
    ("wazuh-bridge", "telemetry.v1.fim_event", True),
    ("wazuh-bridge", "telemetry.v1.scan_finding", True),
    ("wazuh-bridge", "telemetry.v1.network_flow", False),
    ("workers", "telemetry.v1.system_info", False),             # a consumer, not a producer
])
def test_each_service_may_publish_only_its_own_kinds(user, subject, allowed):
    assert run(_publish(user, subject)) is allowed


@pytest.mark.parametrize("user", ["ingest-edge", "sensor-bridge", "wazuh-bridge", "workers"])
def test_no_service_can_delete_or_purge_the_streams(user):
    assert not run(_js_call(user, lambda js: js.delete_stream("TELEMETRY")))
    assert not run(_js_call(user, lambda js: js.purge_stream("TELEMETRY")))
    assert not run(_js_call(user, lambda js: js.purge_stream("TELEMETRY_DLQ")))


@pytest.mark.parametrize("user", ["ingest-edge", "sensor-bridge", "wazuh-bridge"])
def test_producers_cannot_read_telemetry_or_other_services_replies(user):
    assert not run(_subscribe(user, "telemetry.v1.>"))
    assert not run(_subscribe(user, "_INBOX_workers.>")), "the workers' fetched telemetry"
    assert not run(_subscribe(user, "_INBOX.>"))


def test_each_service_can_use_its_own_inbox():
    for user, prefix in INBOX.items():
        assert run(_subscribe(user, f"{prefix}.x")), user


# ------------------------------------------------------- the worker's real flow ---
def test_the_workers_real_consume_ack_and_dead_letter_flow_works():
    import worker as W

    async def flow():
        assert await _publish("ingest-edge", "telemetry.v1.system_info")
        assert await _publish("ingest-edge", "telemetry.v1.system_info")
        nc, errors = await _connect("workers")
        js = nc.jetstream()
        durable = W.DURABLE
        psub = await js.pull_subscribe(
            subject=f"{W.SUBJECT_PREFIX}.>", durable=durable, stream=W.STREAM,
            inbox_prefix=f"{INBOX['workers']}.".encode(),
            config=ConsumerConfig(durable_name=durable, ack_policy=AckPolicy.EXPLICIT,
                                  ack_wait=W.ACK_WAIT, max_ack_pending=W.MAX_ACK_PENDING))
        msgs = await psub.fetch(2, timeout=5)
        await msgs[0].ack()
        before = (await js.stream_info(W.DLQ_STREAM)).state.messages
        await W.dead_letter(js, msgs[1], f"probe {uuid.uuid4().hex[:6]}")
        after = (await js.stream_info(W.DLQ_STREAM)).state.messages
        await nc.close()
        return len(msgs), after - before, errors

    n, parked, errors = run(flow())
    assert n == 2 and parked == 1
    assert not [e for e in errors if "permissions violation" in e], errors


def test_the_workers_cannot_consume_through_another_durable():
    async def other():
        nc, errors = await _connect("workers")
        try:
            await nc.jetstream().pull_subscribe("telemetry.v1.>", durable="someone-else",
                                                stream="TELEMETRY",
                                                inbox_prefix=b"_INBOX_workers.")
            return True
        except Exception:  # noqa: BLE001
            return False
        finally:
            await nc.close()
    assert not run(asyncio.wait_for(other(), 10))


# --------------------------------------------------------------------- TLS ----
def test_the_broker_never_accepts_a_login_in_clear():
    """Raw protocol, as an old or misconfigured client would speak it: the broker must
    demand TLS before it reads any credentials, and never answer the PING."""
    with socket.create_connection((HOST, 4222), timeout=3) as s:
        info = json.loads(s.recv(4096).decode().split(" ", 1)[1])
        assert info.get("tls_required") is True
        s.sendall(b'CONNECT {"user":"workers","pass":"probe-workers-pw","verbose":false}\r\nPING\r\n')
        try:
            got = s.recv(4096)
        except OSError:
            got = b""
        assert b"PONG" not in got, got


def _ctx(cafile):
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


async def _refused(**tls) -> bool:
    """True if no connection came up. nats-py retries a failed TLS handshake instead of
    raising, so the attempt is bounded; the handshake fails BEFORE the CONNECT line, so the
    password is never sent to a broker the client cannot verify."""
    try:
        nc, _ = await asyncio.wait_for(_connect("workers", allow_reconnect=False, **tls), 8)
    except Exception:  # noqa: BLE001  (ssl error, no servers, or the bound above)
        return True
    await nc.close()
    return False


def test_a_broker_cert_from_another_ca_is_refused():
    """A client must not hand its password to a broker it cannot verify (an impostor)."""
    assert run(_refused(tls=_ctx(WRONG_CA)))


def test_the_broker_hostname_is_verified():
    assert run(_refused(tls=_ctx(CA), tls_hostname="not-the-broker"))


def test_the_right_ca_and_hostname_connect():
    """The control for the two tests above: same call, valid trust, it connects."""
    assert not run(_refused(tls=_ctx(CA)))


def test_the_services_tls_helper_verifies_chain_and_hostname():
    import worker as W
    ctx = W.nats_tls()["tls"]
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
