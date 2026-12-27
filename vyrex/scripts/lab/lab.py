#!/usr/bin/env python3
"""The lab-day runner behind `bash scripts/lab/lab.sh` (docs/LAB-SERVER-RUNBOOK.md).

    lab.sh preflight            is this machine ready? every problem comes with its fix
    lab.sh plan                 what would run, in what order, for how long, and what it needs
    lab.sh run [--detach]       run it; --resume continues a run that stopped
    lab.sh status               where the run is now
    lab.sh report               requirement, limit, measured value, met or not, PRDS values
    lab.sh stop                 stop the run and everything it started
    lab.sh check                validate every manifest in steps.d/

A step is one YAML file in scripts/lab/steps.d/. The runner knows nothing about any step: it reads
the manifest, checks what the step needs, runs its command in a process group of its own, watches
time and disk, always runs the step's clean-up, and records what happened in state.json. Judging a
value against its limit happens only in `report`, from numbers a step wrote. A missing number is
printed as "not measured"; nothing here ever fills one in.

Standard library plus PyYAML (python3-yaml, on every Ubuntu server), Python 3.10 or later.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is missing. Fix: sudo apt-get install -y python3-yaml   (or: bash scripts/lab/lab.sh setup)")

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
STEPS_DIR = Path(os.getenv("LAB_STEPS_DIR", HERE / "steps.d"))
RUNS_DIR = Path(os.getenv("LAB_RUNS_DIR", ROOT / "eval" / "lab-runs"))
LAB_HOME = Path(os.getenv("LAB_HOME", Path.home() / "vyrex-lab"))   # VM images, venv, downloads
LOCK = Path(os.getenv("LAB_LOCK", "/tmp/vyrex-lab.lock"))           # one run per machine, not per user
RESERVE_GB = float(os.getenv("LAB_DISK_RESERVE_GB", "20"))   # free space that must remain after a step's own need
FLOOR_GB = float(os.getenv("LAB_DISK_FLOOR_GB", "10"))       # below this a running step is stopped
GRACE_S = float(os.getenv("LAB_GRACE_S", "30"))              # between "please stop" and "stop"
TICK_S = float(os.getenv("LAB_TICK_S", "1"))
API = os.getenv("LAB_API", "http://localhost:8000")

DONE = {"ok", "failed", "timeout", "disk"}             # the step ran and ended
AGAIN = {"pending", "blocked", "interrupted", "disk"}  # what a plain --resume runs again
OPS = {">=": lambda a, b: a >= b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b,
       "<": lambda a, b: a < b, "==": lambda a, b: a == b}


# ---------------------------------------------------------------- manifests
class BadManifest(Exception):
    pass


FIELDS = {"id", "title", "group", "order", "requirements", "run", "cleanup", "minutes", "minutes_source",
          "timeout_minutes", "uses", "after", "needs", "measures", "default", "note"}
NEEDS = {"commands", "python", "ram_gb", "vram_gb", "disk_gb", "arch", "kvm", "sudo", "stack", "internet",
         "files", "images", "env", "person"}
MEASURE = {"id", "requirement", "clause", "what", "op", "limit", "unit", "laptop", "laptop_source"}


def validate(m: dict, name: str) -> dict:
    """The manifest with its defaults filled in, or BadManifest naming what is wrong."""
    def bad(why):
        raise BadManifest(f"{name}: {why}")
    if not isinstance(m, dict):
        bad("is not a YAML mapping")
    if set(m) - FIELDS:
        bad(f"unknown field(s): {', '.join(sorted(set(m) - FIELDS))}")
    for k in ("id", "title", "group", "run", "timeout_minutes", "minutes"):
        if m.get(k) in (None, ""):
            bad(f"'{k}' is required" + (" (write the word unknown if no recorded run took a known time)" if k == "minutes" else ""))
    if m["id"] != name or not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", str(m["id"])):
        bad("'id' must equal the file name and use only lower-case letters, digits, '-' and '.'")
    if m["minutes"] != "unknown":
        if not isinstance(m["minutes"], (int, float)):
            bad("'minutes' is a number or the word unknown")
        if not m.get("minutes_source"):
            bad("a 'minutes' number needs 'minutes_source': the file that records the run it came from")
    if not isinstance(m["timeout_minutes"], (int, float)) or m["timeout_minutes"] <= 0:
        bad("'timeout_minutes' must be a positive number")
    out = {"order": 500, "requirements": [], "cleanup": "", "minutes_source": "", "after": [], "needs": {},
           "measures": [], "default": True, "note": "", **m}
    out["uses"] = list(m.get("uses") or ["machine"])
    for k in ("uses", "after", "requirements", "measures"):
        if not isinstance(out[k], list):
            bad(f"'{k}' must be a list")
    if not isinstance(out["needs"], dict) or set(out["needs"]) - NEEDS:
        bad(f"'needs' may contain only: {', '.join(sorted(NEEDS))}")
    seen = set()
    for x in out["measures"]:
        if not isinstance(x, dict) or not x.get("id") or not x.get("what"):
            bad("every measure needs 'id' and 'what'")
        if set(x) - MEASURE:
            bad(f"measure {x['id']}: unknown field(s): {', '.join(sorted(set(x) - MEASURE))}")
        if x["id"] in seen:
            bad(f"measure {x['id']} appears twice")
        seen.add(x["id"])
        if ("op" in x) != ("limit" in x):
            bad(f"measure {x['id']}: 'op' and 'limit' go together")
        if "op" in x and x["op"] not in OPS:
            bad(f"measure {x['id']}: 'op' must be one of {' '.join(OPS)}")
        if "op" in x and not x.get("requirement"):
            bad(f"measure {x['id']}: a limit needs the 'requirement' it comes from")
        if "laptop" in x and not x.get("laptop_source"):
            bad(f"measure {x['id']}: a 'laptop' value needs 'laptop_source'")
    return out


def load_steps(folder: Path = STEPS_DIR) -> tuple[dict[str, dict], list[str]]:
    """Every valid step in running order, and the problems found. One bad file never hides the others."""
    steps, problems = {}, []
    for f in sorted(folder.glob("*.yaml")):
        try:
            steps[f.stem] = validate(yaml.safe_load(f.read_text(encoding="utf-8")), f.stem)
        except (BadManifest, yaml.YAMLError) as e:
            problems.append(str(e) if isinstance(e, BadManifest) else f"{f.stem}: not valid YAML: {e}")
    for sid, s in list(steps.items()):
        for dep in s["after"]:
            if dep not in steps:
                problems.append(f"{sid}: 'after' names {dep}, which does not exist")
    def cyclic(sid, path=()):
        return sid in path or any(cyclic(d, path + (sid,)) for d in steps.get(sid, {}).get("after", []))
    for sid in [s for s in steps if cyclic(s)]:
        problems.append(f"{sid}: 'after' goes round in a circle")
        del steps[sid]
    return dict(sorted(steps.items(), key=lambda kv: (kv[1]["order"], kv[0]))), problems


def conflict(a: list[str], b: list[str]) -> bool:
    return "machine" in a or "machine" in b or bool(set(a) & set(b))


# ---------------------------------------------------------------- the machine
def sh(cmd: str | list, timeout: float = 20) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C"})
        return p.returncode, (p.stdout + p.stderr).strip()
    except (subprocess.TimeoutExpired, OSError) as e:
        return 127, str(e)


def total_ram_gb() -> float:
    try:
        return round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30, 1)
    except (ValueError, OSError):
        return 0.0


def gpus() -> list[dict]:
    rc, out = sh("nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader,nounits")
    found = []
    for line in out.splitlines() if rc == 0 else []:
        parts = [x.strip() for x in line.split(",")]
        if len(parts) == 3 and parts[1].isdigit():
            found.append({"name": parts[0], "vram_gb": round(int(parts[1]) / 1024, 1), "driver": parts[2]})
    return found


def machine() -> str:
    m = platform.machine().lower()
    return {"amd64": "x86_64", "arm64": "aarch64"}.get(m, m)


_docker_root: str | None = None


def disks() -> dict[str, float]:
    """Free GB of every place a step may fill: the results, Docker's own store, the VM images."""
    global _docker_root
    if _docker_root is None:
        rc, out = sh("docker info -f '{{.DockerRootDir}}'")
        _docker_root = out if rc == 0 and out.startswith("/") else ""
    out = {}
    for label, p in (("results", RUNS_DIR), ("docker", Path(_docker_root) if _docker_root else None), ("vm images", LAB_HOME)):
        if p is None:
            continue
        while not p.exists() and p != p.parent:
            p = p.parent
        try:
            out[label] = round(shutil.disk_usage(p).free / 2**30, 1)
        except OSError:
            continue        # Docker's folder on a Mac lives inside its VM
    return out


def is_lab(env: dict) -> bool:
    """x86-64 and at least 32 GB (a 32 GB machine reports about 31): what docs/LAB-SERVER-RUNBOOK.md asks for."""
    return env.get("arch") == "x86_64" and env.get("ram_gb", 0) >= 30


def environment() -> dict:
    """The environment table BENCHMARKS.md section 1 asks for. No host name, user or address."""
    osname = platform.platform()
    if Path("/etc/os-release").exists():
        osname = dict(re.findall(r'^(\w+)="?(.*?)"?$', Path("/etc/os-release").read_text(), re.M)).get("PRETTY_NAME", osname)
    cpu = ""
    if Path("/proc/cpuinfo").exists():
        cpu = next(iter(re.findall(r"model name\s*:\s*(.+)", Path("/proc/cpuinfo").read_text())), "")
    cpu = cpu or sh("sysctl -n machdep.cpu.brand_string")[1]
    git = lambda a: sh(["git", "-C", str(ROOT), *a.split()])
    rc, dirty = git("status --porcelain --untracked-files=no")
    env = {"arch": machine(), "cpu": cpu, "cores": os.cpu_count(), "ram_gb": total_ram_gb(), "os": osname,
           "kernel": platform.release(), "gpu": gpus(), "free_gb": disks(),
           "docker": sh("docker version --format '{{.Server.Version}} ({{.Server.Arch}})'"),
           "compose": sh("docker compose version --short"),
           "commit": git("rev-parse --short HEAD")[1], "uncommitted_changes": bool(dirty) if rc == 0 else None}
    for k in ("docker", "compose"):
        env[k] = env[k][1] if env[k][0] == 0 else "not available"
    rc, out = sh("lsblk -dno MODEL,ROTA,SIZE")
    env["disk"] = [" ".join(line.split()) for line in out.splitlines()] if rc == 0 else []
    env["lab_hardware"] = is_lab(env)
    return env


def stack_up() -> bool:
    import urllib.request
    try:
        with urllib.request.urlopen(f"{API}/health", timeout=4) as r:
            return r.status == 200
    except OSError:
        return False


def online() -> bool:
    try:
        socket.create_connection(("registry-1.docker.io", 443), timeout=5).close()
        return True
    except OSError:
        return False


def lab_python() -> str:
    return os.getenv("LAB_PYTHON") or sys.executable


def unmet(step: dict, with_person: bool = True) -> list[str]:
    """Why this step cannot start right now, in words a reader can act on. Empty = it can."""
    n, why = step["needs"], []
    for c in n.get("commands", []):
        if not shutil.which(c):
            why.append(f"the command '{c}' is not installed")
    mods = n.get("python", [])
    if mods and sh([lab_python(), "-c", "import " + ", ".join(mods)])[0] != 0:
        why.append(f"Python lacks one of {', '.join(mods)} (bash scripts/lab/lab.sh setup)")
    if n.get("arch") and machine() != n["arch"]:
        why.append(f"needs {n['arch']}, this machine is {machine()}")
    if n.get("ram_gb") and total_ram_gb() < n["ram_gb"] * 0.95:      # a "32 GB" machine reports a little less
        why.append(f"needs {n['ram_gb']} GB RAM, this machine has {total_ram_gb()}")
    if n.get("vram_gb"):
        have = sum(g["vram_gb"] for g in gpus())
        if have < n["vram_gb"] * 0.95:
            why.append(f"needs {n['vram_gb']} GB of NVIDIA memory, found {have}")
    if n.get("kvm") and not os.access("/dev/kvm", os.R_OK | os.W_OK):
        why.append("/dev/kvm is not usable (virtualisation off in the BIOS, or you are not in the kvm group)")
    if n.get("sudo") and sh("sudo -n true")[0] != 0:
        why.append("needs sudo without a password prompt (docs/LAB-SERVER-RUNBOOK.md, 'sudo overnight')")
    for f in n.get("files", []):
        if not (ROOT / f).exists():
            why.append(f"{f} does not exist")
    for v in n.get("env", []):
        if not os.getenv(v):
            why.append(f"the variable {v} is not set")
    for img in n.get("images", []):
        if sh(["docker", "image", "inspect", img])[0] != 0:
            why.append(f"the image {img} is not built or pulled")
    if n.get("stack") and not stack_up():
        why.append(f"the VYREX stack does not answer at {API}/health (docker compose up -d)")
    if n.get("internet") and not online():
        why.append("needs the internet")
    if n.get("person") and not with_person:
        why.append(f"needs someone present: {n['person']} (run it with --with-person)")
    want = float(n.get("disk_gb", 0)) + RESERVE_GB
    for label, free in disks().items():
        if free < want:
            why.append(f"disk ({label}): {free} GB free, needs {want:g} ({n.get('disk_gb', 0)} for the step, {RESERVE_GB:g} kept free)")
    return why


# ---------------------------------------------------------------- processes
def boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return sh("sysctl -n kern.boottime")[1]


def started_at(pid: int) -> str:
    return sh(["ps", "-o", "lstart=", "-p", str(pid)])[1]


def same_process(p: dict | None) -> bool:
    """Is the process we recorded still that process? A number alone is not enough: they are reused."""
    return bool(p) and p.get("boot") == boot_id() and bool(p.get("started")) and started_at(p["pid"]) == p["started"]


def identity(pid: int) -> dict:
    return {"pid": pid, "started": started_at(pid), "boot": boot_id()}


def marked(token: str) -> list[int]:
    """Processes carrying this attempt's token in their environment (Linux): finds children that left
    the process group. Empty elsewhere, where the group is all we have."""
    hits, needle = [], f"LAB_TOKEN={token}".encode()
    for d in Path("/proc").glob("[0-9]*") if Path("/proc/self/environ").exists() else []:
        try:
            if int(d.name) != os.getpid() and needle in (d / "environ").read_bytes().split(b"\0"):
                hits.append(int(d.name))
        except (OSError, ValueError):
            continue
    return hits


def group_alive(a: dict) -> bool:
    if a["proc"].get("boot") != boot_id():
        return False
    if marked(a["token"]):
        return True
    if not a["proc"].get("pid"):      # not known: 0 would mean this runner's own group
        return False
    rc, out = sh(["ps", "-A", "-o", "pgid=,pid=,stat="])
    mine = [x.split() for x in out.splitlines() if x.split()[:1] == [str(a["proc"]["pid"])]]
    mine = [x for x in mine if not x[2].startswith("Z")]
    leader = [x for x in mine if x[1] == x[0]]
    return bool(mine) and (not leader or same_process(a["proc"]))


def end_group(a: dict, popen: subprocess.Popen | None = None) -> None:
    """Ask the step to stop, wait, then make it stop."""
    def send(sig):
        if group_alive(a):
            try:
                if a["proc"].get("pid"):
                    os.killpg(a["proc"]["pid"], sig)
            except (ProcessLookupError, PermissionError):
                pass
            for pid in marked(a["token"]):
                try:
                    os.kill(pid, sig)
                except (ProcessLookupError, PermissionError):
                    pass
    send(signal.SIGTERM)
    t0 = time.monotonic()
    while time.monotonic() - t0 < GRACE_S:
        if popen:
            popen.poll()
        if not group_alive(a):
            return
        time.sleep(min(TICK_S, 0.5))
    send(signal.SIGKILL)
    if popen:
        try:
            popen.wait(10)
        except subprocess.TimeoutExpired:
            pass


# ---------------------------------------------------------------- state
def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_atomic(path: Path, text: str) -> None:
    """Readers and a power cut see the old file or the new one, never half of one."""
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def load_state(run: Path) -> dict:
    return json.loads((run / "state.json").read_text(encoding="utf-8"))


def find_run(name: str | None) -> Path:
    """The named run, or the newest one this runner wrote."""
    if name:
        p = Path(name) if Path(name).is_absolute() or "/" in name else RUNS_DIR / name
        if not (p / "state.json").exists():
            sys.exit(f"no run at {p}")
        return p.resolve()
    runs = [(load_state(d.parent)["created"], d.parent) for d in RUNS_DIR.glob("*/state.json")]
    if not runs:
        sys.exit(f"no run yet under {RUNS_DIR}: bash scripts/lab/lab.sh run")
    return max(runs)[1]


class MachineLock:
    """One run per machine. The system drops it when the runner dies, whatever killed it."""

    def __enter__(self):
        try:                             # an existing file is opened without O_CREAT: Linux refuses
            fd = os.open(LOCK, os.O_RDONLY)      # that on another user's file in /tmp
        except FileNotFoundError:
            fd = os.open(LOCK, os.O_RDONLY | os.O_CREAT, 0o644)
        os.set_inheritable(fd, False)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            sys.exit("another lab run is active on this machine. See: bash scripts/lab/lab.sh status")
        self.fd = fd
        return self

    def __exit__(self, *_):
        os.close(self.fd)


# ---------------------------------------------------------------- the runner
class Runner:
    def __init__(self, run: Path, steps: dict[str, dict], jobs: int, with_person: bool):
        self.dir, self.steps, self.jobs, self.with_person = run, steps, jobs, with_person
        self.state = load_state(run)
        self.running: dict[str, subprocess.Popen | None] = {}
        self.stop = ""
        self.last_disk = 0.0

    def save(self):
        write_atomic(self.dir / "state.json", json.dumps(self.state, indent=1))

    def say(self, text: str):
        line = f"{datetime.now().strftime('%d %b %H:%M:%S')}  {text}"
        print(line, flush=True)
        with open(self.dir / "events.log", "a", encoding="utf-8") as fh:
            fh.write(f"{now()}  {text}\n")

    def st(self, sid: str) -> dict:
        return self.state["steps"][sid]

    def end(self, sid: str, status: str, reason: str = "", rc: int | None = None):
        a = self.st(sid)["attempts"][-1]
        self.clean(sid, a)
        a.update(ended=now(), status=status, reason=reason, rc=rc)
        self.st(sid).update(status=status, reason=reason)
        self.running.pop(sid, None)
        self.save()
        took = human_s(seconds_between(a["started"], a["ended"]))
        self.say(f"{sid}: {status} after {took}" + (f" ({reason})" if reason else ""))

    def clean(self, sid: str, a: dict):
        """The step's own clean-up, after every kind of ending. It is given ten minutes."""
        cmd = a["spec"]["cleanup"]
        if not cmd:
            return
        with open(self.dir / a["dir"] / "cleanup.log", "ab") as log:
            p = subprocess.Popen(["bash", "-c", cmd], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                 stdin=subprocess.DEVNULL, env=self.step_env(sid, a, token=False), start_new_session=True)
            try:
                rc = p.wait(float(os.getenv("LAB_CLEANUP_TIMEOUT_S", "600")))
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait()
                rc = "timeout"
        a["cleanup_rc"] = rc
        if rc != 0:
            self.say(f"{sid}: its clean-up did not finish well ({rc}); see {a['dir']}/cleanup.log")

    def step_env(self, sid: str, a: dict, token: bool = True) -> dict:
        out = self.dir / a["dir"]
        env = {**os.environ, "STEP_ID": sid, "STEP_OUT": str(out), "STEP_KEEP": str(self.dir / "steps" / sid / "keep"),
               "LAB_RUN": str(self.dir), "LAB_PYTHON": lab_python(), "LAB_HOME": str(LAB_HOME)}
        if token:
            env["LAB_TOKEN"] = a["token"]
        return env

    def start(self, sid: str):
        s, spec = self.st(sid), self.steps[sid]
        n = len(s["attempts"]) + 1
        while (self.dir / f"steps/{sid}/attempt-{n}").exists():
            n += 1
        rel = f"steps/{sid}/attempt-{n}"
        out = self.dir / rel
        out.mkdir(parents=True)
        (self.dir / "steps" / sid / "keep").mkdir(exist_ok=True)
        # The spec is stored with the attempt, so a limit edited afterwards cannot change this result.
        a = {"n": n, "dir": rel, "started": now(), "spec": spec, "status": "running",
             "token": hashlib.sha256(f"{self.dir}{sid}{n}{time.time_ns()}".encode()).hexdigest()[:20],
             "proc": {"pid": 0, "started": "", "boot": boot_id()}}
        # Noted before it starts: a runner killed at this moment (power, kill) must find the attempt again.
        s["attempts"].append(a)
        s.update(status="running", reason="")
        self.save()
        # The step writes its own process number and, at the end, its exit code, so a run whose runner was
        # killed can still find it and learn how it ended.
        wrap = 'echo $$ > "$2.pid"; bash -c "$1"; rc=$?; echo $rc > "$2.tmp" && mv "$2.tmp" "$2"; exit $rc'
        stdin = None if spec["needs"].get("person") else subprocess.DEVNULL
        with open(out / "log.txt", "ab") as log:
            p = subprocess.Popen(["bash", "-c", wrap, "lab-step", spec["run"], str(out / "exit-code")], cwd=ROOT,
                                 stdin=stdin, stdout=log, stderr=subprocess.STDOUT, env=self.step_env(sid, a), start_new_session=True)
        a["proc"] = identity(p.pid)
        self.running[sid] = p
        self.save()
        mins = spec["minutes"]
        about = "duration unknown" if mins == "unknown" else f"a recorded run took {human_s(mins * 60)}"
        self.say(f"{sid}: started ({about}; stopped after {human_s(spec['timeout_minutes'] * 60)}). Log: {rel}/log.txt")

    def adopt(self):
        """After a crash of the runner: steps still running are watched again, ended ones are booked."""
        for sid, s in self.state["steps"].items():
            if s["status"] != "running":
                continue
            a = s["attempts"][-1]
            if not a["proc"].get("pid"):
                self.find_again(a)
            if group_alive(a):
                self.say(f"{sid}: still running from before; watching it again")
                self.steps[sid] = a["spec"]
                self.running[sid] = None
            else:
                self.finish(sid)
                if not (self.dir / a["dir"] / "exit-code.pid").exists() and s["status"] == "interrupted":
                    s.update(status="pending", reason="")      # it never started: run it now

    def find_again(self, a: dict):
        """The runner died before it noted the step's process. The step left its number; the command line
        of that process must name this very attempt, because numbers are used again."""
        try:
            pid = int((self.dir / a["dir"] / "exit-code.pid").read_text())
        except (OSError, ValueError):
            return
        if a["proc"]["boot"] == boot_id() and f"{a['dir']}/exit-code" in sh(["ps", "-ww", "-o", "command=", "-p", str(pid)])[1]:
            a["proc"] = identity(pid)

    def finish(self, sid: str):
        a = self.st(sid)["attempts"][-1]
        try:
            rc = int((self.dir / a["dir"] / "exit-code").read_text())
        except (OSError, ValueError):
            return self.end(sid, "interrupted", "it was cut off before it finished (restart, power or kill)")
        self.end(sid, "ok" if rc == 0 else "failed", "" if rc == 0 else f"exit code {rc}", rc)

    def watch(self):
        check_disk = time.monotonic() - self.last_disk > float(os.getenv("LAB_DISK_EVERY_S", "10"))
        low = {}
        if check_disk and self.running:
            self.last_disk = time.monotonic()
            low = {k: v for k, v in disks().items() if v < FLOOR_GB}
        for sid, p in list(self.running.items()):
            a = self.st(sid)["attempts"][-1]
            if p.poll() is not None if p else not group_alive(a):
                end_group(a, p)          # anything it left behind in its group
                self.finish(sid)
            elif seconds_between(a["started"], now()) > a["spec"]["timeout_minutes"] * 60:
                end_group(a, p)
                self.end(sid, "timeout", f"stopped at its limit of {human_s(a['spec']['timeout_minutes'] * 60)}")
            elif low:
                end_group(a, p)
                self.end(sid, "disk", "stopped: only " + ", ".join(f"{v} GB free on {k}" for k, v in low.items()))

    def launch(self):
        held = [u for sid in self.running for u in self.st(sid)["attempts"][-1]["spec"]["uses"]]
        ram = sum(self.steps[s]["needs"].get("ram_gb", 0) for s in self.running)
        for sid, s in self.state["steps"].items():
            if s["status"] != "pending":
                continue
            if len(self.running) >= self.jobs:
                return
            spec = self.steps[sid]
            deps = {d: self.state["steps"].get(d, {"status": "not selected"})["status"] for d in spec["after"]}
            if any(v in ("pending", "running") for v in deps.values()):
                continue
            # A dependency left out of this run is the reader's choice: `needs` still guards the step.
            broken = [f"{d} ({v})" for d, v in deps.items() if v not in ("ok", "not selected")]
            if held and conflict(spec["uses"], held) or self.running and ram + spec["needs"].get("ram_gb", 0) > total_ram_gb():
                held += spec["uses"]      # it is next for these: a later step may not slip in before it
                continue
            why = [f"needs {', '.join(broken)}"] if broken else unmet(spec, self.with_person)
            if why:
                s.update(status="blocked", reason="; ".join(why))
                self.save()
                self.say(f"{sid}: blocked ({s['reason']})")
                continue
            self.start(sid)
            held += spec["uses"]
            ram += spec["needs"].get("ram_gb", 0)

    def loop(self) -> int:
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, lambda n, _f: setattr(self, "stop", signal.Signals(n).name))
        self.state["runner"] = identity(os.getpid())
        self.state["finished"] = None
        self.save()
        self.adopt()
        while not self.stop:
            self.watch()
            if not self.stop:
                self.launch()
            if not self.running and not any(s["status"] == "pending" for s in self.state["steps"].values()):
                break
            time.sleep(TICK_S)
        for sid, p in list(self.running.items()):
            self.say(f"{sid}: stopping ({self.stop})")
            a = self.st(sid)["attempts"][-1]
            end_group(a, p)
            self.end(sid, "interrupted", f"the run was stopped ({self.stop})")
        self.state["runner"] = None
        self.state["finished"] = None if self.stop else now()
        self.save()
        write_atomic(self.dir / "SUMMARY.md", report(self.dir))
        c = counts(self.state)
        self.say(("stopped: " if self.stop else "finished: ") + ", ".join(f"{v} {k}" for k, v in c.items()))
        if self.stop:
            print("continue with: bash scripts/lab/lab.sh run --resume")
            return 130
        print(f"report: {self.dir / 'SUMMARY.md'}")
        return 0 if set(c) <= {"ok", "skipped"} else 1


def counts(state: dict) -> dict:
    out: dict[str, int] = {}
    for s in state["steps"].values():
        out[s["status"]] = out.get(s["status"], 0) + 1
    return out


def seconds_between(a: str, b: str) -> float:
    f = "%Y-%m-%dT%H:%M:%SZ"
    return max(0.0, (datetime.strptime(b, f) - datetime.strptime(a, f)).total_seconds())


def human_s(s: float) -> str:
    if s < 90:
        return f"{s:.0f} s"
    return f"{s / 60:.0f} min" if s < 5400 else f"{s / 3600:.1f} h"


# ---------------------------------------------------------------- choosing steps
def choose(steps: dict[str, dict], only: str, skip: str, with_person: bool) -> dict[str, dict]:
    """--only and --skip take step ids or group names. Steps marked `default: false` run only by name."""
    def words(t):
        return {w for w in re.split(r"[\s,]+", t or "") if w}
    known = set(steps) | {s["group"] for s in steps.values()}
    wrong = (words(only) | words(skip)) - known
    if wrong:
        sys.exit(f"no step or group called: {', '.join(sorted(wrong))}\nsteps: {' '.join(steps)}\n"
                 f"groups: {' '.join(sorted({s['group'] for s in steps.values()}))}")
    out = {}
    for sid, s in steps.items():
        named = bool({sid, s["group"]} & words(only)) if only else s["default"] and (with_person or not s["needs"].get("person"))
        if named and not {sid, s["group"]} & words(skip):
            out[sid] = s
    return out


def cmd_plan(a) -> int:
    steps, problems = load_steps()
    chosen = choose(steps, a.only, a.skip, a.with_person)
    known = unknown = worst = 0.0
    print(f"{'step':<28} {'time (recorded)':<18} {'limit':<9} {'can it start now?'}")
    for sid, s in chosen.items():
        why = unmet(s, True)
        worst += s["timeout_minutes"]
        if s["minutes"] == "unknown":
            unknown += 1
        else:
            known += s["minutes"]
        t = "unknown" if s["minutes"] == "unknown" else human_s(s["minutes"] * 60)
        print(f"{sid:<28} {t:<18} {human_s(s['timeout_minutes'] * 60):<9} {'yes' if not why else 'NO: ' + '; '.join(why)}")
        if a.verbose:
            print(f"    {s['title']}\n    for {', '.join(s['requirements']) or 'no requirement'}; occupies {', '.join(s['uses'])}"
                  + (f"\n    time from {s['minutes_source']}" if s["minutes_source"] else "") + (f"\n    {s['note']}" if s["note"] else ""))
    left = [s for s in steps if s not in chosen]
    print(f"\n{len(chosen)} steps. Recorded time {human_s(known * 60)} for {len(chosen) - int(unknown)} of them (mostly on the laptop); "
          f"{int(unknown)} have never been timed. If every step hit its limit: {human_s(worst * 60)}.")
    print("'NO' is judged now: a step may be able to start once an earlier one (for example stack-up) has run.")
    if left:
        print("Not in this plan: " + ", ".join(f"{x}{' (someone must be there)' if steps[x]['needs'].get('person') else ''}" for x in left))
    for p in problems:
        print(f"BAD MANIFEST  {p}")
    return 0


def cmd_run(a) -> int:
    if a.detach and a.with_person:
        sys.exit("--detach runs without a terminal, so it cannot include steps that need a person.")
    if a.detach:
        LAB_HOME.mkdir(parents=True, exist_ok=True)
        log = LAB_HOME / "detached.log"
        argv = [x for x in sys.argv[1:] if x != "--detach"]
        cmd = [sys.executable, str(Path(__file__).resolve()), *argv]
        if shutil.which("systemd-inhibit") and sh(["systemd-inhibit", "--what=sleep:idle", "true"])[0] == 0:
            cmd = ["systemd-inhibit", "--what=sleep:idle", "--who=vyrex-lab", "--why=lab run", *cmd]
        with open(log, "ab") as fh:
            p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT, start_new_session=True)
        time.sleep(2)
        if p.poll() not in (None, 0):
            sys.exit(f"it did not start. The end of {log}:\n" + "\n".join(log.read_text().splitlines()[-5:]))
        print(f"running in the background; you can log out.\n  see:  bash scripts/lab/lab.sh status\n  log:  {log}")
        return 0
    steps, problems = load_steps()
    for p in problems:
        print(f"BAD MANIFEST (left out)  {p}")
    with MachineLock():
        if a.resume:
            run = find_run(a.run)
            state = load_state(run)
            again = AGAIN | ({"failed", "timeout"} if a.retry_failed else set())
            wanted = choose(steps, a.only, a.skip, a.with_person) if a.only or a.skip or a.all else {**steps}
            for sid, s in state["steps"].items():
                if s["status"] == "running":
                    steps.setdefault(sid, s["attempts"][-1]["spec"])
                elif s["status"] in again:
                    if sid not in steps:
                        s.update(status="skipped", reason="its manifest is gone")
                    elif sid in wanted:
                        s.update(status="pending", reason="")
            if a.only or a.skip or a.all:        # steps this run has not had yet join it, in their usual place
                for sid in wanted:
                    state["steps"].setdefault(sid, {"status": "pending", "reason": "", "attempts": []})
                place = {sid: i for i, sid in enumerate(steps)}
                state["steps"] = dict(sorted(state["steps"].items(), key=lambda kv: place.get(kv[0], len(place))))
            state.setdefault("resumed", []).append(now())
        else:
            chosen = choose(steps, a.only, a.skip, a.with_person)
            if not chosen:
                sys.exit("nothing to run")
            env = environment()
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            run = RUNS_DIR / (a.run or f"{stamp}-{'lab' if env['lab_hardware'] else 'not-lab-hardware'}")
            if run.exists():
                sys.exit(f"{run} exists already; continue it with --resume, or choose another name")
            run.mkdir(parents=True)
            state = {"version": 1, "created": now(), "environment": env, "runner": None, "finished": None,
                     "steps": {sid: {"status": "pending", "reason": "", "attempts": []} for sid in chosen}}
        write_atomic(run / "state.json", json.dumps(state, indent=1))
        r = Runner(run, steps, a.jobs, a.with_person)
        r.say(f"run {run.name}: {len(state['steps'])} steps" + (" (resumed)" if a.resume else ""))
        return r.loop()


def cmd_stop(a) -> int:
    run = find_run(a.run)
    state = load_state(run)
    if same_process(state.get("runner")):
        os.kill(state["runner"]["pid"], signal.SIGTERM)
        print("asked the run to stop; it ends the current step and runs its clean-up")
        while same_process(state["runner"]):
            time.sleep(0.5)
        print("stopped. Continue with: bash scripts/lab/lab.sh run --resume")
        return 0
    with MachineLock():                 # the runner is gone; deal with what it left
        r = Runner(run, load_steps()[0], 1, False)
        left = [sid for sid, s in state["steps"].items() if s["status"] == "running"]
        for sid in left:
            at = r.st(sid)["attempts"][-1]
            end_group(at)
            r.end(sid, "interrupted", "stopped by lab.sh stop")
        print(f"the runner was not running; ended {len(left)} step(s) it had left behind")
    return 0


def cmd_status(a) -> int:
    run = find_run(a.run)
    state = load_state(run)
    alive = same_process(state.get("runner"))
    head = "running" if alive else ("finished " + state["finished"] if state["finished"] else "NOT RUNNING, not finished: bash scripts/lab/lab.sh run --resume")
    print(f"{run.name}: {head}\n" + ", ".join(f"{v} {k}" for k, v in counts(state).items()) + "\n")
    known = unknown = 0
    specs = load_steps()[0]
    for sid, s in state["steps"].items():
        at = s["attempts"][-1] if s["attempts"] else None
        took = human_s(seconds_between(at["started"], at.get("ended") or now())) if at else ""
        print(f"  {s['status']:<12} {sid:<28} {took:<9} {s['reason']}")
        if s["status"] == "pending" and sid in specs:
            m = specs[sid]["minutes"]
            known, unknown = (known, unknown + 1) if m == "unknown" else (known + m, unknown)
        if s["status"] == "running":
            log = run / at["dir"] / "log.txt"
            for line in log.read_text(errors="replace").splitlines()[-a.lines:] if log.exists() else []:
                print(f"      | {line[:150]}")
    if known or unknown:
        print(f"\nstill to come: {human_s(known * 60)} recorded, plus {unknown} step(s) of unknown length")
    print("free disk: " + ", ".join(f"{k} {v} GB" for k, v in disks().items()))
    return 0


# ---------------------------------------------------------------- report
def read_measurements(folder: Path) -> tuple[dict, str]:
    f = folder / "measurements.json"
    if not f.exists():
        return {}, "the step wrote no measurements.json"
    try:
        d = json.loads(f.read_text(encoding="utf-8"))
        assert isinstance(d, dict)
    except (ValueError, AssertionError):
        return {}, "measurements.json is not readable"
    return {k: v if isinstance(v, dict) else {"value": v} for k, v in d.items()}, ""


def fmt(v) -> str:
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, float):
        return f"{v:.4g}" if abs(v) < 1000 else f"{v:,.0f}"
    return f"{v:,}" if isinstance(v, int) else str(v)


def judge(m: dict, got: dict | None, step_status: str) -> str:
    """The only place where a value meets its limit."""
    v = (got or {}).get("value")
    if v is None:
        return "not measured"
    if step_status != "ok":
        return "not judged"
    if "op" not in m:
        return "reported"
    lim = m["limit"]
    number = lambda x: isinstance(x, (int, float)) and not isinstance(x, bool)
    if number(lim) != number(v) or number(v) and v != v:       # yes/no against a number, or NaN
        return "not judged"
    return "met" if OPS[m["op"]](v, lim) else "NOT met"


def results(run: Path, state: dict) -> list[dict]:
    """One row per measure of every step in the run, whatever became of the step."""
    specs, rows = load_steps()[0], []
    for sid, s in state["steps"].items():
        at = s["attempts"][-1] if s["attempts"] else None
        spec = at["spec"] if at else specs.get(sid)
        got, _ = read_measurements(run / at["dir"]) if at else ({}, "")
        for m in spec["measures"] if spec else []:
            g = got.get(m["id"])
            rows.append({"step": sid, "status": s["status"], "measure": m, "got": g,
                         "verdict": judge(m, g, s["status"]), "where": f"{at['dir']}/measurements.json" if at else ""})
    return rows


def cell(t) -> str:
    return str(t).replace("|", "/").replace("\n", " ")


def limit_text(m: dict) -> str:
    return f"{m['op']} {fmt(m['limit'])} {m.get('unit', '')}".strip() if "op" in m else "-"


def value_text(r: dict) -> str:
    g = r["got"] or {}
    if g.get("value") is None:
        return "not measured" + (f" ({g['note']})" if g.get("note") else "")
    t = f"{fmt(g['value'])} {r['measure'].get('unit', '')}".strip()
    return t + (f", n = {fmt(g['n'])}" if g.get("n") is not None else "") + (f" ({g['note']})" if g.get("note") else "")


def report(run: Path) -> str:
    state = load_state(run)
    env, rows = state["environment"], results(run, state)
    out = [f"# VYREX lab run {run.name}", ""]
    if not env.get("lab_hardware"):
        out += ["**This machine is not the lab server** (x86-64 with at least 32 GB RAM). These values may be used to test "
                "the kit. They do not count as lab results (NFR-VAL-03).", ""]
    if not state["finished"]:
        out += ["**The run is not finished.** Everything missing below is missing because it has not run.", ""]
    if env.get("uncommitted_changes"):
        out += [f"The code had uncommitted changes on top of `{env['commit']}`: this run cannot be repeated from the commit alone.", ""]
    gpu = ", ".join(f"{g['name']} {g['vram_gb']} GB (driver {g['driver']})" for g in env["gpu"]) or "none"
    out += ["## Environment", "", "| Item | Value |", "|---|---|"]
    out += [f"| {k} | {cell(v)} |" for k, v in (
        ("CPU / cores", f"{env['cpu']}, {env['cores']} logical cores, {env['arch']}"), ("RAM", f"{env['ram_gb']} GB"), ("GPU", gpu),
        ("Disk", "; ".join(env["disk"]) or "not available"), ("OS / kernel", f"{env['os']} / {env['kernel']}"),
        ("Docker / Compose", f"{env['docker']} / {env['compose']}"), ("VYREX commit", env["commit"]), ("Started", state["created"]),
        ("Finished", state["finished"] or "not finished"))]
    out += ["", "## Results", "",
            "Met or not is decided only for a value a successful step measured. The laptop column is an earlier run on other hardware.", "",
            "| Requirement | Clause | What | Limit | Measured | Verdict | Laptop | Step |", "|---|---|---|---|---|---|---|---|"]
    for r in sorted(rows, key=lambda r: (r["measure"].get("requirement") or "~", str(r["measure"].get("clause", "")))):
        m = r["measure"]
        verdict = f"**{r['verdict']}**" if r["verdict"] in ("met", "NOT met") else r["verdict"]
        if r["verdict"] == "not judged":
            verdict += f" (step {r['status']})" if r["status"] != "ok" else " (the value does not fit the limit's type)"
        lap = f"{fmt(m['laptop'])} {m.get('unit', '')}".strip() if "laptop" in m else "-"
        out.append("| " + " | ".join(cell(x) for x in (m.get("requirement") or "-", m.get("clause", "-"), m["what"], limit_text(m),
                                                      value_text(r), verdict, lap, r["step"])) + " |")
    out += ["", "## Steps", "", "| Step | Result | Took | Tries | Reason or last line of the log |", "|---|---|---|---|---|"]
    for sid, s in state["steps"].items():
        at = s["attempts"][-1] if s["attempts"] else None
        took = human_s(seconds_between(at["started"], at["ended"])) if at and at.get("ended") else "-"
        why = s["reason"]
        if at and not why:
            log = run / at["dir"] / "log.txt"
            lines = [x for x in log.read_text(errors="replace").splitlines() if x.strip()] if log.exists() else []
            why = lines[-1][:140] if lines else ""
        out.append(f"| {sid} | {s['status'] if s['status'] == 'ok' else '**' + s['status'] + '**'} | {took} | {len(s['attempts'])} | {cell(why)} |")
    out += ["", "## PRDS values to update", ""] + prds_section(rows, env, run.name)
    return "\n".join(out) + "\n"


def prds_dir() -> Path:
    return Path(os.getenv("LAB_PRDS_DIR", ROOT.parent.parent / "reports" / "PRDS" / "data"))


def prds_entries(folder: Path) -> dict[str, dict]:
    """id -> file, line, status and current `measured` text, read without running the files."""
    import ast
    out = {}
    for name, fn, at in (("nfrs.py", "N", {"measured": 5, "status": 6}), ("requirements.py", "R", {"status": 4})):
        f = folder / name
        if not f.exists():
            continue
        for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") == fn and node.args and isinstance(node.args[0], ast.Constant):
                get = lambda i: node.args[i].value if len(node.args) > i and isinstance(node.args[i], ast.Constant) else None
                out[get(0)] = {"file": name, "line": node.lineno, **{k: get(i) for k, i in at.items()}}
    return out


def prds_section(rows: list[dict], env: dict, run_name: str) -> list[str]:
    """For each requirement with a value from this run: where it lives, what it says, what was measured."""
    entries, out = prds_entries(prds_dir()), []
    if not entries:
        out += [f"The PRDS source is not on this machine ({prds_dir().name}/ not found): on the machine that has it, set "
                "LAB_PRDS_DIR and run `lab.sh report` again to get file and line numbers.", ""]
    reqs = sorted({r["measure"]["requirement"] for r in rows if r["measure"].get("requirement")})
    for q in reqs:
        mine = [r for r in rows if r["measure"].get("requirement") == q]
        have = [r for r in mine if r["verdict"] in ("met", "NOT met", "reported")]
        if not have:
            continue
        e = entries.get(q)
        out.append(f"### {q}" + (f" (`reports/PRDS/data/{e['file']}` line {e['line']}, status {e['status']})" if e else ""))
        out.append("")
        if e and "measured" in e:
            out += [f"- Now: {e['measured']}"]
        text = "; ".join(f"{r['measure']['what']}: {value_text(r)}" for r in have)
        where = "lab server" if env.get("lab_hardware") else "NOT lab hardware, do not copy"
        out += [f"- Measured ({where}, commit {env['commit']}, run {run_name}): {text}"]
        missed, open_ = [r for r in mine if r["verdict"] == "NOT met"], [r for r in mine if r["verdict"] in ("not measured", "not judged")]
        if missed:
            out.append("- **Limit missed:** " + "; ".join(f"{r['measure']['what']} ({value_text(r)}, limit {limit_text(r['measure'])})" for r in missed))
        if open_:
            out.append("- Still open in this run: " + "; ".join(r["measure"]["what"] for r in open_))
        out += ["- The status letter stays your decision: check every clause in docs/TRACEABILITY-AGREED-TO.md, not only these.", ""]
    if not reqs or not out:
        out.append("Nothing to update: this run measured no value for any requirement.")
    return out


def cmd_report(a) -> int:
    run = find_run(a.run)
    text = report(run)
    if not same_process(load_state(run).get("runner")):
        write_atomic(run / "SUMMARY.md", text)
    print(text)
    rows = results(run, load_state(run))
    write_atomic(run / "results.json", json.dumps([{k: r[k] for k in ("step", "status", "measure", "got", "verdict", "where")} for r in rows], indent=1))
    return 0


# ---------------------------------------------------------------- check
def open_clauses(path: Path | None = None) -> list[dict]:
    """Every clause docs/TRACEABILITY-AGREED-TO.md does not call MET."""
    text, out, req = (path or ROOT / "docs" / "TRACEABILITY-AGREED-TO.md").read_text(encoding="utf-8"), [], ""
    for line in text.splitlines():
        if m := re.match(r"## ((?:N?FR)-[A-Z]+-\d+) ", line):
            req = m[1]
        elif line.startswith("## "):
            req = ""
        elif req and line.startswith("| ") and not line.startswith("| Clause"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if cells[-1] in ("LAB", "MET-LAPTOP-SCALE", "NOT MET", "GAP"):
                m = re.match(r"\((\w+)\) ?(.*)", cells[0])
                out.append({"requirement": req, "clause": m[1] if m else "-", "text": m[2] if m else cells[0], "verdict": cells[-1]})
    return out


def cmd_check(a) -> int:
    steps, problems = load_steps()
    for p in problems:
        print(f"BAD  {p}")
    print(f"{len(steps)} good manifest(s), {len(problems)} problem(s)")
    if a.coverage:
        have = {}
        for sid, s in steps.items():
            for m in s["measures"]:
                have.setdefault((m.get("requirement"), str(m.get("clause", "-"))), []).append(sid)
        print("\nOpen clauses in docs/TRACEABILITY-AGREED-TO.md and the step that measures each:")
        for c in open_clauses():
            by = have.get((c["requirement"], c["clause"]))
            print(f"  {c['requirement']:<12} ({c['clause']:<2}) {c['verdict']:<17} {', '.join(by) if by else 'NO STEP':<34} {c['text'][:70]}")
    return 1 if problems else 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="lab.sh", description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="preflight|plan|run|status|report|stop|check")
    def pick(p):
        p.add_argument("--only", default="", help="step ids or groups, separated by spaces or commas")
        p.add_argument("--skip", default="", help="step ids or groups to leave out")
        p.add_argument("--with-person", action="store_true", help="also the steps that need someone at the machine")
        return p
    p = sub.add_parser("preflight", help="is this machine ready?")
    p.add_argument("--json", action="store_true")
    p = pick(sub.add_parser("plan", help="what would run"))
    p.add_argument("-v", "--verbose", action="store_true")
    p = pick(sub.add_parser("run", help="run the steps"))
    p.add_argument("--resume", action="store_true", help="continue the newest (or --run) run; with --only, --skip or --all also "
                   "steps it has not had yet")
    p.add_argument("--all", action="store_true", help="with --resume: every step this run has not had yet")
    p.add_argument("--retry-failed", action="store_true", help="with --resume: also steps that failed or ran out of time")
    p.add_argument("--jobs", type=int, default=1, help="steps at once, if they do not share anything (default 1)")
    p.add_argument("--detach", action="store_true", help="in the background, so you can log out")
    p.add_argument("--run", help="name of the run folder")
    for name, text in (("status", "where the run is"), ("report", "results against the limits"), ("stop", "stop the run")):
        p = sub.add_parser(name, help=text)
        p.add_argument("--run", help="name of the run folder (default: the newest)")
        if name == "status":
            p.add_argument("-n", "--lines", type=int, default=3, help="log lines of a running step")
    p = sub.add_parser("check", help="validate the manifests")
    p.add_argument("--coverage", action="store_true", help="which open requirement clause has a step")
    a = ap.parse_args()
    if a.cmd == "preflight":
        import preflight
        return preflight.main(a.json)
    if a.cmd == "run" and a.all and not a.resume:
        ap.error("--all goes with --resume; a new run already takes every step")
    if a.cmd == "run" and a.jobs < 1:
        ap.error("--jobs must be at least 1")
    return {"plan": cmd_plan, "run": cmd_run, "status": cmd_status, "report": cmd_report, "stop": cmd_stop, "check": cmd_check}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
