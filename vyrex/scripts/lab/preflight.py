"""`lab.sh preflight`: is this machine ready? Every problem comes with its fix. Changes nothing.

FIX   something a step needs is missing, or the server is open to the network
LOOK  the run works without it, but a result or a safety point suffers
OK    checked and fine

Prints names of settings, never their values. Exit code 1 while a FIX is left.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import sys
from pathlib import Path

import lab

SETUP = "bash scripts/lab/lab.sh setup"
PORTS = {"POSTGRES_PORT": 5432, "TIMESCALE_PORT": 5433, "OPENSEARCH_PORT": 9200, "NATS_PORT": 4222, "NATS_MONITOR_PORT": 8222,
         "API_PORT": 8000, "INGEST_PORT": 8443, "GRAFANA_PORT": 3000, "CONSOLE_PORT": 3001, "N8N_PORT": 5678,
         "MAILPIT_UI_PORT": 8025, "OLLAMA_PORT": 11434}


def read_env(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    return dict(re.findall(r"^([A-Z0-9_]+)=(.*?)\s*$", path.read_text(encoding="utf-8"), re.M))


def settings(env: dict[str, str]) -> list[tuple]:
    """What .env says about passwords and about who can reach the server."""
    if not env:
        return [("FIX", "settings file", ".env does not exist", "bash scripts/lab/lab.sh env")]
    out = []
    # a password this file does not set falls back to the public one in docker-compose.yml
    public = r"(?:change_me|00000000-0000)"
    expected = set(re.findall(rf"^([A-Z0-9_]+)={public}", (lab.ROOT / ".env.example").read_text(encoding="utf-8"), re.M | re.I))
    weak = sorted({k for k in expected if not env.get(k)} | {k for k, v in env.items() if re.match(public, v, re.I)})
    if weak:
        out.append(("FIX", "passwords", f"still the public default: {', '.join(weak)}",
                    "before the first start: delete .env and run 'bash scripts/lab/lab.sh env'. After it: change them by hand "
                    "(the databases keep the password they were created with)"))
    else:
        out.append(("OK", "passwords", "none is a public default", ""))
    local, auth = env.get("BIND_ADDR", "0.0.0.0") in ("127.0.0.1", "::1"), env.get("API_AUTH_REQUIRED", "").lower() == "true"
    if not local and not auth:
        out.append(("FIX", "open to the network", "anyone who can reach this server can use the API without a login",
                    "in .env: BIND_ADDR=127.0.0.1 while measuring, or API_AUTH_REQUIRED=true when laptops or test users connect"))
    else:
        out.append(("OK", "open to the network", "this machine only" if local else "a login is required", ""))
    if not env.get("NVD_API_KEY"):
        out.append(("LOOK", "NVD key", "no NVD_API_KEY: the first copy of the CVE catalogue waits about 20 minutes longer",
                    "free key: https://nvd.nist.gov/developers/request-an-api-key"))
    return out


def forecasts(root: Path) -> list[tuple]:
    """The sealed rankings are not in git, and a forecast without its file can never be scored."""
    ledger, out = root / "forecasts" / "LEDGER.md", []
    for day, digest in re.findall(r"^\| (\d{4}-\d\d-\d\d) \|.*?`([0-9a-f]{64})`", ledger.read_text(encoding="utf-8") if ledger.exists() else "", re.M):
        f = root / "forecasts" / day / "ranking.csv.gz"
        if not f.exists():
            out.append(("FIX", f"forecast {day}", "the ranking file is not here (it is kept outside git)",
                        f"copy it from the backup to forecasts/{day}/ranking.csv.gz"))
        elif hashlib.sha256(f.read_bytes()).hexdigest() != digest:
            out.append(("FIX", f"forecast {day}", "the ranking file is not the one in the ledger", "copy the right one from the backup"))
        else:
            out.append(("OK", f"forecast {day}", "the file matches the ledger", ""))
    return out


def machine(env: dict) -> list[tuple]:
    out = []
    def row(good, name, found, fix, bad="FIX"):
        out.append(("OK" if good else bad, name, found, "" if good else fix))
    row(env["arch"] == "x86_64", "processor", f"{env['arch']}, {env['cpu']}", "results count as lab results only on x86-64", "LOOK")
    row((env["cores"] or 0) >= 8, "cores", str(env["cores"]), "8 or more are asked for", "LOOK")
    row(env["ram_gb"] >= 30, "memory", f"{env['ram_gb']} GB", "32 GB: the AI ladder and the full cluster cannot run with less", "LOOK")
    free = min(env["free_gb"].values(), default=0)
    row(free >= 150, "free disk", f"{free:g} GB", "200 GB is asked for; `lab.sh plan` shows which steps do not fit", "LOOK")
    return out


def commands(steps: dict) -> list[tuple]:
    want = {}
    for sid, s in steps.items():
        for c in s["needs"].get("commands", []):
            want.setdefault(c, []).append(sid)
    for c in ("docker", "make", "git", "curl", "jq", "openssl", "cosign"):
        want.setdefault(c, [])
    missing = sorted(c for c in want if not shutil.which(c))
    if missing:
        hit = sorted({s for c in missing for s in want[c]})
        return [("FIX", "programs", f"missing: {', '.join(missing)}" + (f" (needed by {', '.join(hit)})" if hit else ""), SETUP)]
    return [("OK", "programs", f"{len(want)} found", "")]


def python(steps: dict) -> list[tuple]:
    out = []
    for need in sorted({tuple(s["needs"]["python"]) for s in steps.values() if s["needs"].get("python")}):
        users = [sid for sid, s in steps.items() if tuple(s["needs"].get("python", ())) == need]
        good = lab.sh([lab.lab_python(), "-c", "import " + ", ".join(need)], 60)[0] == 0
        level = "FIX" if any(steps[u]["default"] and not steps[u]["needs"].get("person") for u in users) else "LOOK"
        out.append(("OK" if good else level, "Python libraries", f"{', '.join(need)}: " + ("found" if good else f"missing (needed by {', '.join(users)})"),
                    "" if good else SETUP))
    return out


def docker(env: dict) -> list[tuple]:
    if env["docker"] == "not available":
        rc, out = lab.sh("docker info")
        fix = ("log out and in again (your user was just added to the docker group), or: sudo usermod -aG docker $USER"
               if "permission denied" in out.lower() else f"start Docker, or install it: {SETUP}")
        return [("FIX", "Docker", "does not answer", fix)]
    out = [("OK", "Docker", f"{env['docker']}, compose {env['compose']}", "") if env["compose"] != "not available"
           else ("FIX", "Docker", "the compose plugin is missing", SETUP)]
    if env["gpu"]:
        ready = "nvidia" in lab.sh("docker info -f '{{json .Runtimes}}'")[1]
        out.append(("OK" if ready else "LOOK", "graphics card", ", ".join(f"{g['name']} {g['vram_gb']} GB" for g in env["gpu"])
                    + ("" if ready else ", but Docker cannot use it"), "" if ready else "install the NVIDIA Container Toolkit, then restart Docker"))
    return out


def ports(env: dict[str, str]) -> list[tuple]:
    if lab.stack_up():
        return [("OK", "ports", "VYREX is running and answers", "")]
    busy = []
    for name, default in PORTS.items():
        port = int(env.get(name) or default)
        with socket.socket() as s:
            s.settimeout(0.5)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                busy.append(f"{port} ({name})")
    if busy:
        return [("FIX", "ports", f"in use by another program: {', '.join(busy)}", "stop that program, or set another port in .env")]
    return [("OK", "ports", "all free", "")]


def host() -> list[tuple]:
    """Linux only: what was chosen at installation, and what would stop a long run."""
    if sys.platform != "linux":
        return [("LOOK", "system", f"{sys.platform}: this kit is made for Ubuntu", "use this machine only to read the plan")]
    out, checks = [], str(lab.HERE / "host-checks.sh")
    if lab.sh("docker info")[0] == 0:
        rc, text = lab.sh(["bash", checks, "encryption"])
        out.append(("OK", "disk encryption", "on", "") if rc == 0 else
                   ("LOOK", "disk encryption", (text.splitlines() or ["not known"])[-1],
                    "NFR-SEC-04 (c) needs LUKS, which is chosen when Ubuntu is installed: decide now, before there is data"))
    rc, text = lab.sh(["bash", checks, "time"])
    out.append(("OK", "clock", "kept by a time server", "") if rc == 0 else
               ("FIX", "clock", "not synchronised", "LAB_NTP=<the lab's time server> " + SETUP))
    maps = Path("/proc/sys/vm/max_map_count")
    if maps.exists() and int(maps.read_text()) < 262144:
        out.append(("FIX", "memory maps", "vm.max_map_count is too low for OpenSearch", SETUP))
    if lab.sh("systemctl is-enabled sleep.target")[1].strip() != "masked":
        out.append(("LOOK", "sleep", "this computer may go to sleep and stop a 24 h run",
                    "sudo systemctl mask sleep.target suspend.target hibernate.target"))
    if lab.sh("sudo -n true")[0] != 0:
        out.append(("LOOK", "sudo", "asks for a password, so steps that need it cannot run at night", "run those steps (cut-install) by day"))
    return out


def source(env: dict) -> list[tuple]:
    if env["uncommitted_changes"] is None:
        return [("FIX", "source", "not a git copy: a result could not name the version it measured", "git clone the repository")]
    if env["uncommitted_changes"]:
        return [("LOOK", "source", f"commit {env['commit']} plus changes that are not committed", "commit them: a result names its commit")]
    return [("OK", "source", f"commit {env['commit']}", "")]


def check() -> list[tuple]:
    env, steps = lab.environment(), lab.load_steps()[0]
    dot = read_env(lab.ROOT / ".env")
    rows = machine(env) + source(env) + commands(steps) + docker(env) + python(steps) + settings(dot) + ports(dot) + forecasts(lab.ROOT) + host()
    rows.append(("OK", "internet", "reachable", "") if lab.online() else
                ("LOOK", "internet", "not reachable", "needed for the first part: images, feeds and models"))
    return rows


def main(as_json: bool = False) -> int:
    rows = check()
    fixes = sum(r[0] == "FIX" for r in rows)
    if as_json:
        print(json.dumps([dict(zip(("level", "name", "found", "fix"), r)) for r in rows], indent=1))
        return 1 if fixes else 0
    for level in ("FIX", "LOOK", "OK"):
        for _, name, found, fix in (r for r in rows if r[0] == level):
            print(f"{level:<5} {name:<20} {found}")
            if fix:
                print(f"{'':<26} -> {fix}")
    looks = sum(r[0] == "LOOK" for r in rows)
    print(f"\n{fixes} to fix, {looks} to look at, {len(rows) - fixes - looks} fine. "
          + ("Repeat this after each fix." if fixes else "Ready. Next: bash scripts/lab/lab.sh plan"))
    return 1 if fixes else 0
