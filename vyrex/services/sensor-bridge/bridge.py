"""sensor-bridge — turns file-based sensor output into telemetry on the broker.

Suricata and Zeek are server-side sensors that write FILES (eve.json / *.log), not
REST. This bridge tails those files and publishes normalized envelopes into the SAME
JetStream pipeline every other source uses, so the existing workers fan them out to
TimescaleDB + OpenSearch. The broker interface stays stable (no parallel ingestion).

  Suricata eve.json (event_type=alert) -> kind=ids_alert        (source_tool=suricata)
  Zeek  conn/dns/http/ssl/... logs     -> kind=traffic_metadata (source_tool=zeek)

Internal sensors publish straight to the broker (they run on the SOC host); only remote
*agents* go through ingest-edge's mTLS edge (see DECISIONS D-033). The bridge stamps
ingested_at because it IS the ingestion point for this data; workers still re-validate.

Modes:  --once (publish everything currently in the files, then exit)  |  default (tail -f).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import ssl
import uuid
from datetime import datetime, timezone
from pathlib import Path

import nats

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("sensor-bridge")


def env(k: str, d: str) -> str:
    return os.getenv(k) or d


NATS_URL = env("NATS_URL", "nats://nats:4222")
SUBJECT_PREFIX = env("INGEST_SUBJECT_PREFIX", "telemetry.v1")
AGENT_ID = env("SENSOR_AGENT_ID", "sensor-001")
HOST_ID = env("SENSOR_HOST_ID", "soc-sensor-01")
HOSTNAME = env("SENSOR_HOSTNAME", "soc-sensor-01")
EVE_PATH = Path(env("SURICATA_EVE", "/var/log/suricata/eve.json"))
ZEEK_DIR = Path(env("ZEEK_LOG_DIR", "/zeek-logs"))
FALCO_LOG = Path(env("FALCO_LOG", "/falco/events.json"))   # Falco file_output (JSON lines)
POLL = float(env("BRIDGE_POLL_SEC", "2"))
# Reliability (review fix D2). Offsets used to live only in memory, so every restart re-read
# every log from byte 0 and re-published everything — and with a random event_id each time,
# so the copies could never be de-duplicated downstream. Now offsets are persisted (with the
# file's inode, to notice rotation/truncation), only COMPLETE lines are consumed (a line the
# tool is still writing is left for the next poll instead of being parsed, failed and
# skipped forever), and event_id is derived from (file, inode, byte offset), so a re-read
# line keeps its id and JetStream's Nats-Msg-Id de-duplication drops the copy.
STATE_FILE = Path(env("BRIDGE_STATE_DIR", "/var/lib/sensor-bridge")) / "offsets.json"
ID_NAMESPACE = uuid.UUID("6f1c2f6e-5a0b-4c3e-9d6a-0b1e9a7c4d21")
MAX_CHUNK = int(env("BRIDGE_MAX_CHUNK_BYTES", str(8 << 20)))   # per file per poll

def nats_tls() -> dict:
    """TLS options for nats.connect (the broker requires TLS: deploy/nats/nats.conf).

    The broker's certificate is verified against the platform CA in NATS_CA_FILE, chain and
    hostname, TLS 1.2 or newer. Unset means no CA to verify with: the connection fails
    against a TLS broker rather than trusting an unverified one."""
    ca = os.getenv("NATS_CA_FILE")
    if not ca:
        return {}
    ctx = ssl.create_default_context(cafile=ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return {"tls": ctx}


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def envelope(kind: str, source_tool: str, payload: dict, raw_ref: str | None) -> dict:
    return {
        "schema_version": "1.0",
        "event_id": str(uuid.uuid4()),
        "agent_id": AGENT_ID,
        "host": {"host_id": HOST_ID, "hostname": HOSTNAME, "os": "linux"},
        "collected_at": now(),
        "ingested_at": now(),          # bridge is the ingestion point for sensor data
        "kind": kind,
        "source_tool": source_tool,
        "raw_ref": raw_ref,
        "labels": {"env": "lab", "layer": "network"},
        "payload": payload,
    }


def suricata_alert(ev: dict) -> dict | None:
    if ev.get("event_type") != "alert":
        return None
    a = ev.get("alert", {})
    payload = {
        "signature": a.get("signature"),
        "signature_id": a.get("signature_id"),
        "category": a.get("category"),
        "severity": a.get("severity"),
        "action": a.get("action"),
        "proto": ev.get("proto"),
        "src_ip": ev.get("src_ip"), "src_port": ev.get("src_port"),
        "dest_ip": ev.get("dest_ip"), "dest_port": ev.get("dest_port"),
        "app_proto": ev.get("app_proto"),
    }
    return envelope("ids_alert", "suricata", payload, raw_ref=str(ev.get("flow_id")))


def zeek_record(logname: str, rec: dict) -> dict:
    payload = {"log": logname, **rec}
    raw = rec.get("uid") or rec.get("fuid") or rec.get("id")
    return envelope("traffic_metadata", "zeek", payload, raw_ref=str(raw) if raw else None)


def falco_event(rec: dict) -> dict:
    # Falco JSON: {rule, priority, output, time, output_fields:{...}}
    payload = {
        "rule": rec.get("rule"),
        "priority": rec.get("priority"),
        "output": rec.get("output"),
        "fields": rec.get("output_fields", {}),
    }
    return envelope("runtime_alert", "falco", payload, raw_ref=rec.get("rule"))


class Publisher:
    def __init__(self, js):
        self.js = js
        self.count = 0

    async def send(self, e: dict) -> None:
        # Nats-Msg-Id = the deterministic event_id: a re-published line is dropped by the
        # broker's de-duplication window instead of becoming a second alert.
        await self.js.publish(f"{SUBJECT_PREFIX}.{e['kind']}", json.dumps(e).encode(),
                              headers={"Nats-Msg-Id": e["event_id"]})
        self.count += 1


def line_event_id(path: Path, inode: int, offset: int) -> str:
    return str(uuid.uuid5(ID_NAMESPACE, f"{path}:{inode}:{offset}"))


def load_offsets() -> dict:
    try:
        return json.loads(STATE_FILE.read_text())
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        log.error("offset state unreadable (%s): starting from the beginning; "
                  "deterministic event ids keep re-sent lines de-duplicable", e)
        return {}


def save_offsets(state: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    with tmp.open("w") as fh:
        json.dump(state, fh)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, STATE_FILE)                 # atomic: never a half-written state file


def read_new_lines(path: Path, state: dict) -> tuple[list[tuple[int, str]], int, int]:
    """Complete lines after the saved offset: ([(line_start_offset, text)], inode, new_offset).

    Resumes from the saved offset only if it is the SAME file (inode) and the file has not
    shrunk below it; otherwise the log was rotated or truncated, so start again from 0.
    """
    st = path.stat()
    saved = state.get(str(path)) or {}
    off = saved.get("offset", 0)
    if saved.get("inode") != st.st_ino or off > st.st_size:
        off = 0
    with path.open("rb") as fh:
        fh.seek(off)
        data = fh.read(MAX_CHUNK)
    lines, start = [], 0
    while True:
        nl = data.find(b"\n", start)
        if nl < 0:
            break                               # incomplete last line: wait for the rest
        lines.append((off + start, data[start:nl].decode("utf-8", "replace")))
        start = nl + 1
    if not lines and len(data) == MAX_CHUNK:    # one line longer than a whole chunk
        log.warning("skipping an oversized line in %s at offset %d", path, off)
        start = len(data)
    return lines, st.st_ino, off + start


def _parse(kind: str, path: Path, text: str) -> dict | None:
    """One log line -> envelope (or None to skip). Malformed JSON is skipped, as before."""
    text = text.strip()
    if not text or (kind == "zeek" and text.startswith("#")):   # Zeek TSV headers
        return None
    try:
        rec = json.loads(text)
    except json.JSONDecodeError:
        return None
    if kind == "suricata":
        return suricata_alert(rec)
    if kind == "zeek":
        return zeek_record(path.stem, rec)     # conn, dns, http, ssl, ...
    return falco_event(rec)


def _sources() -> list[tuple[str, Path]]:
    out = [("suricata", EVE_PATH)] if EVE_PATH.exists() else []
    out += [("zeek", p) for p in sorted(ZEEK_DIR.glob("*.log"))]
    if FALCO_LOG.exists():
        out.append(("falco", FALCO_LOG))
    return out


async def drain(pub: Publisher, kind: str, path: Path, state: dict) -> int:
    """Publish the new complete lines of one file; return how many were published.

    The offset is saved only AFTER the lines are published: a crash in between re-reads
    them, and their deterministic ids let the broker drop the duplicates.
    """
    lines, inode, new_off = read_new_lines(path, state)
    sent = 0
    for off, text in lines:
        e = _parse(kind, path, text)
        if e:
            e["event_id"] = line_event_id(path, inode, off)
            await pub.send(e)
            sent += 1
    state[str(path)] = {"inode": inode, "offset": new_off}
    return sent


async def tail_step(pub: Publisher, state: dict, persist: bool = True) -> int:
    sent = 0
    for kind, path in _sources():
        sent += await drain(pub, kind, path, state)
        if persist:
            save_offsets(state)
    return sent


async def run_once(pub: Publisher) -> None:
    # Whole current contents, deliberately ignoring saved offsets (`make sensors-test`).
    # Deterministic ids still make an immediate re-run de-duplicable at the broker.
    n = await tail_step(pub, {}, persist=False)
    log.info("published current contents: %d event(s)", n)


async def run_tail(pub: Publisher) -> None:
    state = load_offsets()
    log.info("tailing %s, %s/*.log and %s (resuming %d saved offset(s))",
             EVE_PATH, ZEEK_DIR, FALCO_LOG, len(state))
    while True:
        await tail_step(pub, state)
        await asyncio.sleep(POLL)


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true", help="publish current contents then exit")
    args = ap.parse_args()

    nc = await nats.connect(NATS_URL, name="sensor-bridge", max_reconnect_attempts=-1,
                             inbox_prefix=env("NATS_INBOX_PREFIX", "_INBOX").encode(),  # own inbox: deploy/nats/nats.conf
                             **nats_tls())
    js = nc.jetstream()
    pub = Publisher(js)
    try:
        if args.once:
            await run_once(pub)
        else:
            await run_tail(pub)
    finally:
        log.info("published %d sensor event(s)", pub.count)
        await nc.drain()


if __name__ == "__main__":
    asyncio.run(main())
