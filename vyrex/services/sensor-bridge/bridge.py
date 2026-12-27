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
import hashlib
import json
import logging
import os
import re
import ssl
import time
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
FEED_EVERY = float(env("BRIDGE_FEED_SEC", "60"))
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


_FRACTION = re.compile(r"(\.\d{6})\d+")


def event_time(value) -> str | None:
    """The sensor's own timestamp for an event, as ISO-8601 UTC, or None.

    Suricata writes "2026-11-30T10:11:12.123456+0000", Zeek an epoch float (or ISO),
    Falco "2026-11-30T10:11:12.123456789Z". Used for collected_at AND ingested_at, so that
    re-reading the same line yields the same (event_id, ingested_at) idempotency key: the
    bridge used to stamp now(), so a line re-read after JetStream's 2-minute de-duplication
    window became a second TimescaleDB row (review finding)."""
    if value is None or value == "":
        return None
    try:
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat()
        text = _FRACTION.sub(r"\1", str(value).strip()).replace("Z", "+00:00")
        if re.search(r"[+-]\d{4}$", text):                      # +0000 -> +00:00
            text = text[:-2] + ":" + text[-2:]
        t = datetime.fromisoformat(text)
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        return t.astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        return None


def envelope(kind: str, source_tool: str, payload: dict, raw_ref: str | None,
             at: str | None = None) -> dict:
    stamp = at or now()        # the event's own time when the sensor gives one
    return {
        "schema_version": "1.0",
        "event_id": str(uuid.uuid4()),
        "agent_id": AGENT_ID,
        "host": {"host_id": HOST_ID, "hostname": HOSTNAME, "os": "linux"},
        "collected_at": stamp,
        "ingested_at": stamp,          # deterministic per line: see event_time()
        "kind": kind,
        "source_tool": source_tool,
        # Absent, not empty: the event format wants text here, and the worker refused every
        # event without one (a Zeek line that has no uid, a Falco alert that names no rule).
        **({"raw_ref": str(raw_ref)[:512]} if raw_ref else {}),
        "labels": {"env": "lab", "layer": "network"},
        "payload": payload,
    }


def techniques(found) -> str | None:
    """ATT&CK technique ids a rule names, wherever it puts them: Suricata's metadata, Falco's tags."""
    ids = sorted({m.upper().replace("_", ".") for m in re.findall(r"\bT\d{4}(?:[._]\d{3})?\b", json.dumps(found or ""), re.I)})
    return ",".join(ids) or None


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
        "techniques": techniques(a.get("metadata")),
    }
    return envelope("ids_alert", "suricata", payload, raw_ref=str(ev.get("flow_id")),
                    at=event_time(ev.get("timestamp")))


def zeek_record(logname: str, rec: dict) -> dict:
    payload = {"log": logname, **rec}
    raw = rec.get("uid") or rec.get("fuid") or rec.get("id")
    return envelope("traffic_metadata", "zeek", payload, raw_ref=str(raw) if raw else None,
                    at=event_time(rec.get("ts")))


def falco_event(rec: dict) -> dict:
    # Falco JSON: {rule, priority, output, time, output_fields:{...}}
    payload = {
        "rule": rec.get("rule"),
        "priority": rec.get("priority"),
        "output": rec.get("output"),
        "fields": rec.get("output_fields", {}),
        "hostname": rec.get("hostname"),        # the host it happened on; the bridge runs somewhere else
        "techniques": techniques(rec.get("tags")),
    }
    return envelope("runtime_alert", "falco", payload, raw_ref=rec.get("rule"), at=event_time(rec.get("time")))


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


def line_event_id(path: Path, inode: int, offset: int, gen: int = 0, text: str = "") -> str:
    """Deterministic per line: the same line read again gets the same id (so copies are
    de-duplicated), but a NEW line at an old position does not. Position alone was the key,
    so after a copytruncate rotation (same inode, offset back to 0) new alerts reused old
    ids: dropped as duplicates by the broker, or indexed over the old alert in OpenSearch
    (review finding). The file generation (bumped on every rotation or truncation) and a
    digest of the line's content now take part."""
    digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]
    return str(uuid.uuid5(ID_NAMESPACE, f"{path}:{inode}:{gen}:{offset}:{digest}"))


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


def read_new_lines(path: Path, state: dict) -> tuple[list[tuple[int, str]], int, int, int]:
    """Complete lines after the saved offset: ([(start_offset, text)], inode, new_offset, gen).

    Resumes from the saved offset only if it is the SAME file (inode) and the file has not
    shrunk below it; otherwise the log was rotated or truncated, so start again from 0 in a
    new generation (part of each line's event id).
    """
    st = path.stat()
    saved = state.get(str(path)) or {}
    off = saved.get("offset", 0)
    gen = saved.get("gen", 0)
    if saved and (saved.get("inode") != st.st_ino or off > st.st_size):
        off, gen = 0, gen + 1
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
    return lines, st.st_ino, off + start, gen


_WARNED_NOT_JSON: set[str] = set()   # files already reported as not JSON (warn once each)


def _parse(kind: str, path: Path, text: str) -> dict | None:
    """One log line -> envelope (or None to skip). Malformed JSON is skipped, as before."""
    text = text.strip()
    if not text or (kind == "zeek" and text.startswith("#")):   # Zeek TSV headers
        return None
    try:
        rec = json.loads(text)
    except json.JSONDecodeError:
        if kind == "zeek" and str(path) not in _WARNED_NOT_JSON:
            # Zeek's default output is TSV; every line of such a log would be skipped here.
            _WARNED_NOT_JSON.add(str(path))
            log.warning("%s is not JSON (Zeek writes TSV unless LogAscii::use_json=T); "
                        "its lines are skipped", path)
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
    lines, inode, new_off, gen = read_new_lines(path, state)
    sent = 0
    for off, text in lines:
        e = _parse(kind, path, text)
        if e:
            e["event_id"] = line_event_id(path, inode, off, gen, text)
            await pub.send(e)
            sent += 1
    state[str(path)] = {"inode": inode, "offset": new_off, "gen": gen}
    return sent


async def tail_step(pub: Publisher, state: dict, persist: bool = True) -> int:
    sent = 0
    for kind, path in _sources():
        sent += await drain(pub, kind, path, state)
        if persist:
            save_offsets(state)
    return sent


def feed_event(at: float | None = None) -> dict | None:
    """Seconds since each sensor last wrote anything. An alert log is silent on a quiet network and
    on a dead sensor alike; the file itself is not: Suricata writes statistics every few seconds and
    Zeek writes every connection. Sent as traffic_metadata, which this bridge may publish anyway."""
    at, age = at or time.time(), {}
    for kind, path in _sources():
        try:
            quiet = max(0.0, at - path.stat().st_mtime)
        except OSError:                       # rotated away between the listing and the look
            continue
        age[kind] = round(min(quiet, age.get(kind, quiet)), 1)
    return envelope("traffic_metadata", "sensor-bridge", {"log": "sensor_feed", "quiet_s": age}, raw_ref=None) if age else None


async def run_once(pub: Publisher) -> None:
    # Whole current contents, deliberately ignoring saved offsets (`make sensors-test`).
    # Deterministic ids still make an immediate re-run de-duplicable at the broker.
    n = await tail_step(pub, {}, persist=False)
    log.info("published current contents: %d event(s)", n)


async def run_tail(pub: Publisher) -> None:
    state = load_offsets()
    log.info("tailing %s, %s/*.log and %s (resuming %d saved offset(s))",
             EVE_PATH, ZEEK_DIR, FALCO_LOG, len(state))
    told = 0.0
    while True:
        await tail_step(pub, state)
        if time.monotonic() - told >= FEED_EVERY or not told:
            told = time.monotonic()
            feed = feed_event()
            if feed:
                await pub.send(feed)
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
