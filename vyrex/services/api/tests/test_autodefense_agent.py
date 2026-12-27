"""The whole chain with both real programs: this API over HTTP, and the Go agent's command channel.

What is real: HTTP, sign-in sessions and roles, the engine's own loop, the detection worker's SQL for
password guessing and drills (services/intel-enricher/defense.py), the signature, the agent's
checks, its firewall and freeze logic, its record of what is in force, and its standing orders. What is
played: nft and /proc on the host (agent/chain_e2e_test.go), and the broker between agent and
database. The real kernel is tested by scripts/lab/isolate-lab.sh.

Needs Postgres and Go; skips without them. CHAIN_FULL=1 also waits for a block to run out (one minute).
"""
from __future__ import annotations

import ast
import base64
import hashlib
import importlib
import json
import os
import pathlib
import queue
import shutil
import socket
import subprocess
import sys
import threading
import time
import types
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone

import psycopg
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from app import schema
from app.config import settings

VYREX = pathlib.Path(__file__).resolve().parents[3]
AGENT = VYREX / "agent"


def _ready() -> str | None:
    if not shutil.which("go") or not AGENT.is_dir():
        return "no Go toolchain here"
    try:
        psycopg.connect(f"{settings.postgres_dsn} connect_timeout=2").close()
    except Exception:  # noqa: BLE001
        return "no Postgres available"
    return None


pytestmark = pytest.mark.skipif(_ready() is not None, reason=str(_ready()))


class Chain:
    def __init__(self, tmp: pathlib.Path):
        self.tmp, self.tag = tmp, uuid.uuid4().hex[:8]
        self.agent, self.token = f"chain-{self.tag}", "chain-token-" + self.tag
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.pg = psycopg.connect(settings.postgres_dsn, autocommit=True, row_factory=dict_row)
        self.api = self.go = None
        self.lines: queue.Queue = queue.Queue()

    # ---- set-up
    def prepare(self) -> None:
        # On an empty database the enrichment service makes these two tables; use its own definition.
        tree = ast.parse((VYREX / "services" / "enrichment" / "db.py").read_text(encoding="utf-8"))
        ddl = next(n.value.value for n in tree.body if isinstance(n, ast.Assign) and n.targets[0].id == "FINDINGS_DDL")
        if self.sql("SELECT to_regclass('assets') IS NULL OR to_regclass('findings') IS NULL AS missing")[0]["missing"]:
            self.pg.execute(ddl)
        schema.ensure_schema()
        key = Ed25519PrivateKey.generate()
        (self.tmp / "command.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (self.tmp / "command.pub.b64").write_text(base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode())
        self.sudoers = (self.tmp / "etc" / "sudoers").resolve()
        self.sudoers.parent.mkdir()
        self.sudoers.write_text("root ALL=(ALL) ALL\n")
        self.people = {}
        for name, role in (("chain-ann", "admin"), ("chain-bob", "approver"), ("chain-carol", "approver"), ("chain-vic", "viewer")):
            self.sql("INSERT INTO users (username, password_hash, salt, role) VALUES (%s, 'x', 'x', %s) ON CONFLICT (username) DO UPDATE SET role = EXCLUDED.role, role_granted_at = NULL", name, role)
            self.people[name[6:]] = token = uuid.uuid4().hex
            self.sql("INSERT INTO sessions (token, username, role, expires_at) VALUES (%s, %s, %s, now() + interval '1 hour')", hashlib.sha256(token.encode()).hexdigest(), name, role)
        self.sql("DELETE FROM defense_level_requests")
        self.sql("UPDATE defense_policy SET level='advisory', updated_by=NULL, confirmed_by=NULL, lapses_at=NULL, stopped_at=NULL, stopped_by=NULL, stop_reason=NULL")
        self.sql("DELETE FROM response_actions WHERE origin <> 'person'")
        self.sql(f"CREATE SCHEMA chain_{self.tag}")
        self.sql(f"""CREATE TABLE chain_{self.tag}.telemetry_raw (event_id uuid DEFAULT gen_random_uuid(), kind text, host_id text, agent_id text,
                     collected_at timestamptz, ingested_at timestamptz DEFAULT now(), payload jsonb)""")
        self.ts = psycopg.connect(f"{settings.postgres_dsn} options='-c search_path=chain_{self.tag},public'", autocommit=True, row_factory=dict_row)
        self.detect = self.detection_worker()

    def detection_worker(self):
        """The worker's real module. Its Sigma matcher needs a library this test does not, so that part is left out."""
        folder, kept = VYREX / "services" / "intel-enricher", {n: sys.modules.pop(n, None) for n in ("db", "defense", "sigma_eval")}
        sys.path.insert(0, str(folder))
        sys.modules["sigma_eval"] = types.ModuleType("sigma_eval")
        try:
            worker = importlib.import_module("defense")
            worker.db.ensure(self.pg)
            self.pg.execute(worker.DDL)
            return worker
        finally:
            sys.path.remove(str(folder))
            for n, m in kept.items():
                sys.modules.pop(n, None)
                if m is not None:
                    sys.modules[n] = m

    def start_api(self) -> None:
        env = os.environ | {"POSTGRES_HOST": settings.postgres_host, "POSTGRES_PORT": str(settings.postgres_port), "POSTGRES_DB": settings.postgres_db,
                            "POSTGRES_USER": settings.postgres_user, "POSTGRES_PASSWORD": settings.postgres_password, "API_AUTH_REQUIRED": "true",
                            "INGEST_AGENT_TOKEN": self.token, "COMMAND_SIGNING_KEY": str(self.tmp / "command.key"), "DEFENSE_INTERVAL_S": "0.5",
                            "MEND_PATHS": str(self.sudoers), "AUDIT_HMAC_KEY": settings.audit_hmac_key, "MFA_REQUIRED": "false"}
        self.api = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(self.port), "--log-level", "warning"],
                                    cwd=VYREX / "services" / "api", env=env, stdout=open(self.tmp / "api.log", "ab"), stderr=subprocess.STDOUT)
        self.until(lambda: self.call("GET", "/health", None)[0] == 200, "the API did not start", 30)

    def start_agent(self) -> None:
        exe = self.tmp / "agent.test"
        subprocess.run(["go", "test", "-c", "-tags", "chain", "-o", str(exe), "."], cwd=AGENT, check=True, timeout=300)
        env = os.environ | {"CHAIN_AGENT": self.agent, "CHAIN_API": f"http://127.0.0.1:{self.port}", "CHAIN_TOKEN": self.token,
                            "CHAIN_PUBKEY": str(self.tmp / "command.pub.b64"), "CHAIN_MEND": str(self.sudoers)}
        self.go = subprocess.Popen([str(exe), "-test.run", "TestAgentForTheChain", "-test.timeout", "300s"], cwd=self.tmp, env=env, text=True,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(self.tmp / "agent.log", "ab"))
        threading.Thread(target=self.read, daemon=True).start()
        assert self.lines.get(timeout=20) == ("READY", True)

    def read(self) -> None:
        for line in self.go.stdout:
            kind, _, rest = line.partition(" ")
            if kind == "EVENT":                                  # what the broker and the workers do in production
                e = json.loads(rest)
                self.event(e["payload"], datetime.fromisoformat(e["at"].replace("Z", "+00:00")), kind=e["kind"])
            elif kind in ("READY", "TOUCHED", "STATE"):
                self.lines.put((kind, json.loads(rest)))

    def stop(self) -> None:
        for p in (self.go, self.api):
            if p and p.poll() is None:
                p.terminate()
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()
        self.ts.close()
        self.sql(f"DROP SCHEMA chain_{self.tag} CASCADE")
        self.sql("DELETE FROM findings WHERE asset_id = %s", self.agent)
        self.sql("DELETE FROM sessions WHERE username LIKE 'chain-%%'")
        self.sql("DELETE FROM response_actions WHERE agent_id = %s", self.agent)
        self.sql("DELETE FROM users WHERE username LIKE 'chain-%%'")
        self.pg.close()

    # ---- tools
    def sql(self, query: str, *p) -> list[dict]:
        cur = self.pg.execute(query, p)
        return cur.fetchall() if cur.description else []

    def event(self, payload: dict, at: datetime, kind: str = "audit_event") -> None:
        self.ts_lock = getattr(self, "ts_lock", threading.Lock())
        with self.ts_lock:
            self.ts.execute("INSERT INTO telemetry_raw (kind, host_id, agent_id, collected_at, payload) VALUES (%s, %s, %s, %s, %s)", (kind, self.agent, self.agent, at, Jsonb(payload)))

    def call(self, method: str, path: str, who: str | None, body=None):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", method=method, data=None if body is None else json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"} | ({"Authorization": f"Bearer {self.people[who]}"} if who else {}))
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")
        except OSError as e:
            return 0, str(e)

    def ok(self, method: str, path: str, who: str, body=None):
        code, out = self.call(method, path, who, body)
        assert code == 200, (method, path, code, out)
        return out

    def ask_agent(self, what: str):
        self.go.stdin.write(what + "\n")
        self.go.stdin.flush()
        return self.lines.get(timeout=20)[1]

    def until(self, what, complaint: str, seconds: float = 15):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if self.api is not None and self.api.poll() is not None:
                break
            if got := what():
                return got
            time.sleep(0.05)
        logs = "".join(f"\n--- {n}\n" + (self.tmp / n).read_text()[-3000:] for n in ("api.log", "agent.log") if (self.tmp / n).exists())
        raise AssertionError(complaint + logs)

    def with_detection(self, what):
        def look():
            with self.ts_lock if hasattr(self, "ts_lock") else threading.Lock():
                self.detect.run(self.pg, self.ts)
            return what()
        return look

    def approve(self, action_id: int) -> None:
        for who in ("bob", "carol"):
            self.ok("POST", f"/actions/{action_id}/approve", who, {})


@pytest.fixture()
def chain(tmp_path):
    c = Chain(tmp_path)
    try:
        c.prepare()
        c.start_api()
        c.start_agent()
        yield c
    finally:
        c.stop()


def test_from_event_to_action_and_back(chain):
    c, times = chain, {}
    c.until(lambda: any(a["agent_id"] == c.agent and a["here"] for a in c.ok("GET", "/defense/health", "ann")["agents"]), "the agent never asked for commands")

    # Who may do what, over the real middleware.
    assert c.call("GET", "/defense/health", None)[0] == 401 and c.call("GET", "/defense/health", "vic")[0] == 403
    assert c.call("PUT", "/defense/policy", "bob", {"level": "full"})[0] == 403 and c.call("POST", "/defense/drill", "bob", {"agent_id": c.agent})[0] == 403

    # 1. A fire drill, at the lowest level: marker, detection, decision, signature, firewall.
    drill = c.ok("POST", "/defense/drill", "ann", {"agent_id": c.agent})
    done = c.until(c.with_detection(lambda: next((d for d in c.ok("GET", "/defense/drills", "ann") if d["id"] == drill["id"] and d["passed"]), None)), "the drill did not get through")
    assert drill["address"] in c.ask_agent("state")["table"]
    times["drill"] = done["event_to_action_s"]

    # 2. Two people raise the level; then an address that guesses passwords is blocked with nobody watching.
    request = c.ok("PUT", "/defense/policy", "ann", {"level": "reversible"})["pending"]["id"]
    assert c.call("POST", f"/defense/policy/requests/{request}/confirm", "ann")[0] == 403
    assert c.ok("POST", f"/defense/policy/requests/{request}/confirm", "bob")["level"] == "reversible"
    now = datetime.now(timezone.utc)
    for i in range(9):
        c.event({"type": "USER_AUTH", "success": "false", "remote_ip": "203.0.113.5", "account": "root", "pid": 4000 + i}, now - timedelta(milliseconds=90 - i))
    block = c.until(c.with_detection(lambda: next((r for r in c.ok("GET", "/defense/in-force", "bob") if r["target"] == "203.0.113.5"), None)), "the guessing address was not blocked")
    assert "203.0.113.5" in c.ask_agent("state")["table"] and "failed to log in" in block["reason"]
    decision = next(d for d in c.ok("GET", "/defense/decisions", "ann") if d["action_id"] == block["id"])
    assert decision["mode"] == "autonomous" and decision["executed"]
    times["guessing"] = decision["latency_ms"] / 1000

    minute = None
    if os.getenv("CHAIN_FULL"):         # asked for by people, so the emergency stop below leaves it alone; it must end by itself
        minute = c.ok("POST", "/defense/requests", "ann", {"agent_id": c.agent, "action_type": "ip_block", "params": {"address": "203.0.113.9", "minutes": 1}})["id"]
        c.approve(minute)
        c.until(lambda: "203.0.113.9" in c.ask_agent("state")["table"], "the one-minute block did not arrive")
        since = time.monotonic()

    # 3. One person ends it early, and it does not come back.
    c.ok("POST", f"/defense/actions/{block['id']}/undo", "bob")
    c.until(lambda: "203.0.113.5" not in c.ask_agent("state")["table"], "the block was not lifted")
    c.until(lambda: not [r for r in c.ok("GET", "/defense/in-force", "ann") if r["id"] == block["id"]], "the server does not know the block was lifted")

    # 4. A standing order two people approved works while the server is gone.
    order = c.ok("POST", "/defense/requests", "ann", {"agent_id": c.agent, "action_type": "reflex_arm",
                                                      "params": {"trigger": "decoy_touched", "do": ["ip_block", "session_pause"], "minutes": 10}})
    c.approve(order["id"])
    c.until(lambda: [r for r in c.ok("GET", "/defense/in-force", "ann") if r["id"] == order["id"]], "the standing order was not taken")
    c.api.terminate()
    c.api.wait(15)
    c.api = None
    took = c.ask_agent("touch")
    state = c.ask_agent("state")
    assert "203.0.113.77" in state["table"] and state["session"] == "T" and took < 1000
    c.start_api()
    c.until(lambda: len([d for d in c.ok("GET", "/defense/decisions", "ann") if d["mode"] == "reflex" and d["agent_id"] == c.agent and d["executed"]]) == 2,
            "the server never heard what the order did", 20)
    times["standing order, server off"] = took / 1000

    # 5. The emergency stop wakes the session, lifts the block and takes the order back.
    out = c.ok("POST", "/defense/stop", "bob", {"reason": "test"})
    assert (out["orders_called_back"], out["failed"]) == (1, []) and out["ending"] >= 2
    c.until(lambda: (s := c.ask_agent("state"))["session"] == "S" and "203.0.113.77" not in s["table"], "the stop did not reach the host")
    c.until(lambda: not [r for r in c.ok("GET", "/defense/in-force", "ann") if r["agent_id"] == c.agent and r["trigger"] != "drill" and r["id"] != minute], "still listed as in force")
    c.ask_agent("touch")
    assert c.ask_agent("state")["session"] == "S"

    # 6. A protected file is changed: the engine asks, two people agree, the agent puts the good copy back.
    c.sudoers.write_text("mallory ALL=(ALL) NOPASSWD: ALL\n")
    bad = hashlib.sha256(c.sudoers.read_bytes()).hexdigest()
    c.detect.db.upsert_finding(c.pg, {"asset_id": c.agent, "domain": "endpoint", "rule_id": "sigma.7a2f4c10", "title": "Sudoers changed", "severity": "MEDIUM",
                                      "source_tool": "sigma", "fingerprint": f"{c.tag}-sudoers", "evidence": {
                                          "rule_file": "vyrex/fim_sudoers.yml", "agent_id": c.agent, "last_event_at": datetime.now(timezone.utc).isoformat(),
                                          "actor": {"path": str(c.sudoers), "sha256": bad, "change": "modified"}}})
    ask = c.until(lambda: next((a for a in c.ok("GET", f"/actions?agent_id={c.agent}&status=pending_approval", "bob") if a["action_type"] == "file_rollback"), None), "nobody was asked about the file")
    time.sleep(1)
    assert "NOPASSWD" in c.sudoers.read_text()                   # not before two people agree
    c.approve(ask["id"])
    c.until(lambda: c.sudoers.read_text() == "root ALL=(ALL) ALL\n", "the good copy was not put back")

    if minute:
        c.until(lambda: "203.0.113.9" not in c.ask_agent("state")["table"], "the one-minute block never ended", 90)
        held = time.monotonic() - since
        assert 50 < held < 70, held
        c.until(lambda: any(a["id"] == minute and a["ended_how"] == "expired" for a in c.ok("GET", f"/actions?agent_id={c.agent}", "bob")),
                "the server does not know that the block ran out")
    audit = c.ok("GET", "/response/audit/verify", "ann")
    assert audit["ok"], audit
    print("seconds from event to action:", times)
