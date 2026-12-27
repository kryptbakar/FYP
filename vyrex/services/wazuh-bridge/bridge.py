"""wazuh-bridge — pull host-monitoring signal from the Wazuh Manager into the pipeline.

Wazuh's REST API is embedded in the Manager (port 55000, JWT auth) since 4.0 — the old
standalone wazuh-api repo is deprecated. This bridge authenticates, pulls **FIM (syscheck)**
and **SCA/CIS** results, normalizes them to the unified schema, and publishes onto the same
JetStream pipeline everything else uses:

  Wazuh syscheck (FIM)      -> kind=fim_event     (source_tool=wazuh)
  Wazuh SCA/CIS checks      -> kind=scan_finding  (source_tool=wazuh)

Reconciliation with our Go agent (D-035): both do FIM independently and BOTH feed the
pipeline tagged by source_tool — that's a multi-tool consensus signal, not duplication; the
Phase-F Fusion Engine dedups/merges by dedup_key and boosts confidence when they agree.

Until 2026-12-27 a live run could not have worked: every file in Wazuh's database was sent as
"modified" on every pull (the API lists files, not changes), all of them under one made-up host
name, only for the manager itself, and nothing ever ran it a second time.

Modes:  --from-fixtures (offline, deterministic) | --once | --every N (seconds; the service does this).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import ssl
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import nats

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("wazuh-bridge")


def env(k: str, d: str) -> str:
    return os.getenv(k) or d


NATS_URL = env("NATS_URL", "nats://nats:4222")
SUBJECT_PREFIX = env("INGEST_SUBJECT_PREFIX", "telemetry.v1")
WAZUH_URL = env("WAZUH_API_URL", "https://wazuh-manager:55000")
WAZUH_USER = env("WAZUH_API_USER", "wazuh-wui")
WAZUH_PASS = env("WAZUH_API_PASSWORD", "wazuh-wui")
AGENT_ID = env("WAZUH_AGENT_ID", "wazuh-001")
HOST_ID = env("WAZUH_HOST_ID", "wazuh-monitored-01")
FIXTURES = Path(__file__).parent / "fixtures"
PAGE = 500                          # the most the API gives at once
LOOKBACK_H = float(env("WAZUH_LOOKBACK_HOURS", "24"))        # changes older than this are not news at the first pull
SCA_EVERY_H = 6.0                   # an unchanged result is sent again this often, so it does not age out
IDS = uuid.UUID("0b7a8a52-7d38-4c1e-8f43-2f1a6d6e9b10")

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

# Wazuh syscheck event type -> our fim_event change enum.
_FIM_CHANGE = {"added": "created", "modified": "modified", "deleted": "deleted"}


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def envelope(kind: str, payload: dict, raw_ref: str | None, host: str = HOST_ID, at: str | None = None, ident: str | None = None) -> dict:
    return {
        "schema_version": "1.0", "event_id": str(uuid.uuid5(IDS, f"{host}|{ident}")) if ident else str(uuid.uuid4()), "agent_id": AGENT_ID,
        "host": {"host_id": host, "hostname": host, "os": "linux"},
        "collected_at": at or now(), "ingested_at": now(),
        "kind": kind, "source_tool": "wazuh", **({"raw_ref": str(raw_ref)[:512]} if raw_ref else {}),
        "labels": {"env": "lab", "layer": "host"}, "payload": payload,
    }


def when(text) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def fim_change(item: dict, since: datetime, first: bool) -> str | None:
    """What happened to this file since the last pull, or None when nothing did.

    /syscheck lists every file Wazuh knows: `date` is when it last recorded something about it and
    `changes` how often. A file with one entry was only ever added; on the first pull that is
    the inventory and not an event."""
    if item.get("event"):                                   # an alert-shaped record names the change itself
        return _FIM_CHANGE.get(item["event"], "modified")
    at = when(item.get("date"))
    if at is None or at <= since or item.get("type", "file") != "file":
        return None
    if int(item.get("changes") or 1) <= 1:
        return None if first else "created"
    return "modified"


def fim_envelope(item: dict, host: str = HOST_ID, change: str | None = None) -> dict:
    change = change or _FIM_CHANGE.get(item.get("event"), "modified")
    payload = {"path": item.get("file") or item.get("path"), "change": change}
    if item.get("sha256"):
        payload["sha256"] = item["sha256"]
    if item.get("size") is not None:
        try:
            payload["size"] = int(item["size"])
        except (TypeError, ValueError):
            pass
    return envelope("fim_event", payload, raw_ref=payload["path"], host=host, at=item.get("date"),
                    ident=f"fim|{payload['path']}|{item.get('date')}|{item.get('sha256')}" if item.get("date") else None)


def cis_numbers(compliance) -> list[str]:
    """The CIS numbers of a check. The API writes [{"key": "cis", "value": "4.1.1"}], older ones [{"cis": ["4.1.1"]}]."""
    out: list[str] = []
    for c in compliance or []:
        v = c.get("value") if c.get("key") == "cis" else c.get("cis")
        out += v if isinstance(v, list) else str(v).split(",") if v else []
    return [x.strip() for x in out if x and x.strip()]


def sca_envelope(check: dict, host: str = HOST_ID) -> dict:
    payload = {
        "scan_type": "cis_sca",
        "check_id": check.get("id"),
        "title": check.get("title"),
        "policy": check.get("policy"),
        "result": check.get("result"),               # passed | failed | not applicable
        "policy_id": check.get("policy_id"),
        "rationale": check.get("rationale"),
        "remediation": check.get("remediation"),
        "cis": cis_numbers(check.get("compliance")),
        "compliance": check.get("compliance"),
    }
    return envelope("scan_finding", payload, raw_ref=str(check.get("id")), host=host)


# ---------------------------------------------------------------- sources ----
def from_fixtures() -> tuple[list, list]:
    syscheck = json.loads((FIXTURES / "syscheck.json").read_text())
    sca = json.loads((FIXTURES / "sca_checks.json").read_text())
    return syscheck, sca


def wazuh_tls_verify():
    """TLS verification for the Wazuh manager API. It used to be switched off for every
    live run. Now: verify against WAZUH_CA_FILE when given (the manager's self-signed CA),
    else against the system CAs; turning it off needs an explicit WAZUH_TLS_INSECURE=true,
    and says so in the log."""
    ca = env("WAZUH_CA_FILE", "")
    if ca:
        return ca
    if env("WAZUH_TLS_INSECURE", "false").lower() == "true":
        log.warning("WAZUH_TLS_INSECURE=true: the manager's certificate is NOT verified")
        return False
    return True


class Manager:
    """The Wazuh API, one login per pull (its token lives 15 minutes)."""

    def __init__(self, client: httpx.Client):
        self.c = client
        r = client.post(f"{WAZUH_URL}/security/user/authenticate", auth=(WAZUH_USER, WAZUH_PASS))
        if r.status_code == 401:
            raise RuntimeError("Wazuh refused the user name or password (WAZUH_API_USER, WAZUH_API_PASSWORD)")
        r.raise_for_status()
        self.h = {"Authorization": f"Bearer {r.json()['data']['token']}"}

    def pages(self, path: str, **params):
        """Every item, page by page. The old call stopped at 500 without saying so."""
        offset = 0
        while True:
            r = self.c.get(WAZUH_URL + path, headers=self.h, params={**params, "limit": PAGE, "offset": offset})
            r.raise_for_status()
            d = r.json()["data"]
            yield from d["affected_items"]
            offset += len(d["affected_items"])
            if not d["affected_items"] or offset >= d.get("total_affected_items", 0):
                return

    def machines(self) -> list[tuple[str, str]]:
        """(id, name) of the agents to ask. 000 is the manager itself: only when there is nobody else."""
        wanted = [x.strip() for x in env("WAZUH_TARGET_AGENT", "").split(",") if x.strip()]
        found = [(str(a["id"]), a.get("name") or str(a["id"])) for a in self.pages("/agents", select="id,name,status")
                 if (str(a["id"]) in wanted if wanted else a.get("status") == "active")]
        return [a for a in found if a[0] != "000" or wanted] or found


class Memory:
    """What was already sent. In memory only: after a restart the last hours are read again, and the
    events carry the same ids, so nothing is counted twice."""

    def __init__(self) -> None:
        self.seen: dict[str, datetime] = {}
        self.sca: dict[tuple, tuple[str, datetime]] = {}


def from_live(m: Manager, mem: Memory) -> list[dict]:
    out, at = [], datetime.now(timezone.utc)
    machines, checks, failed = m.machines(), 0, 0
    for aid, host in machines:
        first = aid not in mem.seen
        since = mem.seen.get(aid) or at - timedelta(hours=LOOKBACK_H)
        newest = since
        for item in m.pages(f"/syscheck/{aid}", sort="-date"):
            d = when(item.get("date"))
            if d is not None and d <= since:
                break                                       # newest first: the rest is older
            change = fim_change(item, since, first)
            if d is not None:
                newest = max(newest, d)
            if change:
                out.append(fim_envelope(item, host, change))
        mem.seen[aid] = newest
        for p in m.pages(f"/sca/{aid}"):
            for c in m.pages(f"/sca/{aid}/checks/{p['policy_id']}"):
                checks += 1
                failed += c.get("result") == "failed"
                key, old = (aid, p["policy_id"], c.get("id")), mem.sca.get((aid, p["policy_id"], c.get("id")))
                if old is None or old[0] != c.get("result") or at - old[1] > timedelta(hours=SCA_EVERY_H):
                    mem.sca[key] = (c.get("result"), at)
                    out.append(sca_envelope({**c, "policy_id": p["policy_id"], "policy": p.get("name")}, host))
    # Said on every pull, so that "nothing new" and "not connected" are not the same silence.
    out.append(envelope("scan_finding", {"scan_type": "pull", "machines": len(machines), "checks": checks, "failed": failed}, raw_ref=None))
    return out


def from_files() -> list[dict]:
    syscheck, sca = from_fixtures()
    return [fim_envelope(i) for i in syscheck] + [sca_envelope(c) for c in sca]


async def publish(js, events: list[dict]) -> None:
    for e in events:
        await js.publish(f"{SUBJECT_PREFIX}.{e['kind']}", json.dumps(e).encode(), headers={"Nats-Msg-Id": e["event_id"]})


def pull(mem: Memory) -> list[dict]:
    with httpx.Client(verify=wazuh_tls_verify(), timeout=30) as c:
        return from_live(Manager(c), mem)


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--from-fixtures", action="store_true", help="offline: use bundled Wazuh API samples")
    ap.add_argument("--once", action="store_true", help="one pull, then stop")
    ap.add_argument("--every", type=float, default=float(env("WAZUH_PULL_SEC", "300")), help="seconds between pulls")
    args = ap.parse_args()
    nc = await nats.connect(NATS_URL, name="wazuh-bridge", max_reconnect_attempts=-1,
                             inbox_prefix=env("NATS_INBOX_PREFIX", "_INBOX").encode(),  # own inbox: deploy/nats/nats.conf
                             **nats_tls())
    js, mem = nc.jetstream(), Memory()
    try:
        while True:
            try:
                events = from_files() if args.from_fixtures else await asyncio.to_thread(pull, mem)
                await publish(js, events)
                kinds = [e["kind"] for e in events]
                log.info("wazuh: %d file change(s), %d CIS result(s) sent (%s)", kinds.count("fim_event"),
                         sum(e["payload"].get("scan_type") == "cis_sca" for e in events), "samples" if args.from_fixtures else "live")
            except Exception as e:  # noqa: BLE001 - the manager is away: say so and ask again
                if args.once or args.from_fixtures:
                    raise
                log.error("wazuh: %s: %s. Trying again in %.0f s", type(e).__name__, str(e)[:300], args.every)
            if args.once or args.from_fixtures:
                return
            await asyncio.sleep(args.every)
    finally:
        await nc.drain()


if __name__ == "__main__":
    asyncio.run(main())
