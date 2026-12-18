"""Drive the pre-registered plan (../plan.yaml) on the victim over SSH (item 49).

Phases: wait for the victim -> routine-admin baseline -> quiet gap -> each Atomic Red Team
test, verbatim from the vendored atomics with only the plan's input overrides, spaced
ATTACK_GAP_S apart -> settle. Writes /out/runlog.json with UTC epoch times, which
score.py joins with what VYREX detected. Cleanup commands are not run: the victim is thrown
away, and cleanup would add events of its own.
"""
import http.server
import json
import os
import re
import socket
import subprocess
import threading
import time
from pathlib import Path

import yaml

SIM = Path("/sim")
OUT = Path("/out")
VICTIM = os.environ.get("VICTIM", "victim")
GAP = float(os.environ.get("ATTACK_GAP_S", "45"))
BENIGN_GAP = float(os.environ.get("BENIGN_GAP_S", "8"))
QUIET = float(os.environ.get("QUIET_S", "60"))
SETTLE = float(os.environ.get("SETTLE_S", "120"))
ONLY = {t for t in os.environ.get("ONLY", "").split(",") if t}  # smoke runs: a subset of techniques
SSH = ["ssh", "-i", "/keys/attacker", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
       "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=5", f"root@{VICTIM}"]


class Sink(http.server.SimpleHTTPRequestHandler):
    """Serves payloads/ and accepts any POST (the exfiltration endpoint)."""
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(SIM / "payloads"), **kw)

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok\n")

    def log_message(self, *a):
        pass


def serve():
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", 8000), Sink)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


def _text(x) -> str:
    return x.decode("utf-8", "replace") if isinstance(x, bytes) else (x or "")


def run_on_victim(shell: str, script: str, timeout: float = 240) -> dict:
    t0 = time.time()
    try:
        p = subprocess.run(SSH + [shell, "-s"], input=script, capture_output=True, text=True, timeout=timeout)
        rc, out = p.returncode, (p.stdout + p.stderr)
    except subprocess.TimeoutExpired as e:
        rc, out = "timeout", _text(e.stdout) + _text(e.stderr)
    return {"t0": t0, "t1": time.time(), "rc": rc, "out_tail": out[-400:]}


def atomic(technique: str, guid: str) -> dict:
    tests = yaml.safe_load((SIM / "atomics" / f"{technique}.yaml").read_text())["atomic_tests"]
    (a,) = [t for t in tests if t["auto_generated_guid"] == guid]
    return a


def render(a: dict, overrides: dict, attacker_ip: str) -> str:
    vals = {k: str(v.get("default")) for k, v in (a.get("input_arguments") or {}).items()}
    vals.update({k: str(v).replace("{attacker_ip}", attacker_ip) for k, v in (overrides or {}).items()})
    cmd = a["executor"]["command"]
    for k, v in vals.items():
        cmd = cmd.replace("#{" + k + "}", v)
    left = re.findall(r"#\{(\w+)\}", cmd)
    if left:
        raise SystemExit(f"{a['name']}: unresolved inputs {left}")
    return cmd


def main() -> None:
    plan = yaml.safe_load((SIM / "plan.yaml").read_text())
    bad = [c for c in plan["benign"] if not isinstance(c, str)]
    if bad:
        raise SystemExit(f"plan.yaml: baseline entries must be strings: {bad}")
    ip = socket.gethostbyname(socket.gethostname())
    serve()
    for _ in range(90):
        if run_on_victim("sh", "true", timeout=10)["rc"] == 0:
            break
        time.sleep(2)
    else:
        raise SystemExit("victim never accepted SSH")
    log = {"attacker_ip": ip, "victim": VICTIM, "gap_s": GAP, "art_commit": plan["art_commit"]}
    if ONLY:
        plan["tests"] = [t for t in plan["tests"] if t["technique"] in ONLY]
        plan["benign"] = plan["benign"][:3]
        log["partial"] = sorted(ONLY)
    print(f"attacker {ip}: baseline ({len(plan['benign'])} commands)", flush=True)
    log["baseline"] = {"start": time.time(), "commands": []}
    for c in plan["benign"]:
        r = run_on_victim("bash", c.replace("{attacker_ip}", ip), timeout=120)
        log["baseline"]["commands"].append({"cmd": c, **r})
        time.sleep(BENIGN_GAP)
    log["baseline"]["end"] = time.time()
    time.sleep(QUIET)
    log["tests"] = []
    for i, t in enumerate(plan["tests"], 1):
        a = atomic(t["technique"], t["guid"])
        shell = "bash" if a["executor"]["name"] == "bash" else "sh"
        cmd = render(a, t.get("inputs"), ip)
        print(f"[{i:2}/{len(plan['tests'])}] {t['technique']} {a['name']}", flush=True)
        r = run_on_victim(shell, cmd)
        log["tests"].append({**t, "name": a["name"], "shell": shell, "command": cmd, **r})
        (OUT / "runlog.json").write_text(json.dumps(log, indent=1))
        time.sleep(max(0.0, GAP - (r["t1"] - r["t0"])))
    time.sleep(SETTLE)
    log["end"] = time.time()
    (OUT / "runlog.json").write_text(json.dumps(log, indent=1))
    print("done", flush=True)


if __name__ == "__main__":
    main()
