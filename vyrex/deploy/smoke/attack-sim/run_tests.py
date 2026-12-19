#!/usr/bin/env python3
"""Run one set of attack tests (or benign commands) on a victim over SSH and log the windows.

    python3 run_tests.py --set dev --ssh "ssh -F cfg host" --out runlog.json [--delivery stdin|c]

Used by measurement 2 (v2/PREREGISTRATION.md). For every test: its own prerequisite commands
are run, the prerequisites checked again, then the attack, then its cleanup. Whether a test is
valid is decided here, before anything is scored. All times are the victim's clock. Commands
and output are written to the log and never printed, so a sealed set stays unread.
"""
import argparse
import json
import pathlib
import re
import shlex
import subprocess
import time

HERE = pathlib.Path(__file__).parent
ATOMICS = "/root/AtomicRedTeam/atomics"


class Victim:
    def __init__(self, ssh: str, recover: str | None):
        self.ssh, self.recover, self.offset, self.recoveries = shlex.split(ssh), recover, 0.0, 0
        self.clock_fixes = 0
        self.sync()

    def raw(self, remote: str, stdin: str = "", timeout: float = 90):
        t0 = time.time()
        p = subprocess.Popen(self.ssh + [remote], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, start_new_session=True)
        try:
            out, _ = p.communicate(stdin.encode(), timeout=timeout)
            rc = p.returncode
        except subprocess.TimeoutExpired:
            p.kill()
            out, rc = (p.communicate()[0] or b""), "timeout"
        return rc, out.decode("utf-8", "replace"), t0 + self.offset, time.time() + self.offset

    def run(self, shell: str, script: str, delivery: str, timeout: float):
        if delivery == "c":
            return self.raw(f"{shell} -c {shlex.quote(script)}", timeout=timeout)
        return self.raw(f"{shell} -s", script, timeout)

    def sync(self):
        a = time.time()
        rc, out, *_ = self.raw("date +%s.%N", timeout=15)
        b = time.time()
        if rc == 0:
            self.offset = float(out.split()[-1]) - (a + b) / 2
        return rc == 0

    def fix_clock(self) -> None:
        """Some tests set the clock; the next test's events would then carry times years away."""
        before = self.offset
        if self.sync() and abs(self.offset - before) > 1:
            self.clock_fixes += 1
            self.raw(f"date -s @{time.time() + 0.05:.2f}", timeout=15)
            self.sync()

    def alive(self) -> bool:
        """True if the victim answers; otherwise bring it back with the recover command."""
        for _ in range(3):
            if self.raw("true", timeout=10)[0] == 0:
                return True
            time.sleep(3)
        if not self.recover:
            raise SystemExit("the victim does not answer any more")
        self.recoveries += 1
        subprocess.run(self.recover, shell=True, capture_output=True, timeout=400)
        for _ in range(30):
            if self.sync():
                return False
            time.sleep(4)
        raise SystemExit("the victim did not come back")


# Kills whatever earlier logins left running, so that an attack still at work in the background does
# not reach into the next window. Run after the window has closed. (Ending the login session is not
# enough: logind lets its processes live on.)
END_SESSIONS = ("own=$(cut -d: -f3 /proc/self/cgroup); cd /sys/fs/cgroup/user.slice/user-0.slice && "
                "for s in session-*.scope; do [ \"/user.slice/user-0.slice/$s\" = \"$own\" ] || echo 1 > $s/cgroup.kill; done; true")


def fill(text: str, inputs: dict) -> str:
    for _ in range(3):  # a default may name another input
        for k, v in inputs.items():
            text = text.replace("#{" + k + "}", v)
    return text.replace("$PathToAtomicsFolder", ATOMICS).replace("PathToAtomicsFolder", ATOMICS)


def prerequisites(v: Victim, t: dict) -> list[bool]:
    ok = []
    sh = "bash" if t["dep_executor"] == "bash" else "sh"
    for d in t["deps"]:
        check, get = fill(d["check"], t["inputs"]), fill(d["get"], t["inputs"])
        good = v.run(sh, check, "stdin", 60)[0] == 0
        if not good and get:
            v.run(sh, "export DEBIAN_FRONTEND=noninteractive\n" + get, "stdin", 240)
            good = v.run(sh, check, "stdin", 60)[0] == 0
        ok.append(good)
    return ok


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", required=True)
    ap.add_argument("--attacks", default=str(HERE / "v2/attacks.json"))
    ap.add_argument("--ssh", required=True)
    ap.add_argument("--recover")
    ap.add_argument("--out", required=True)
    ap.add_argument("--delivery", choices=["stdin", "c"], default="stdin")
    ap.add_argument("--gap", type=float, default=3)
    ap.add_argument("--tail", type=float, default=2, help="seconds after the command that still count")
    ap.add_argument("--timeout", type=float, default=60)
    ap.add_argument("--empty-every", type=int, default=5)
    ap.add_argument("--prefix", default="", help="text put before every script, e.g. a cd for the benign set")
    ap.add_argument("--empty-script", default="true", help="what an empty window runs: the launcher, doing nothing")
    ap.add_argument("--strict-exit", action="store_true", help="any non-zero exit code makes a test invalid")
    ap.add_argument("--invalid-if", help="regular expression: a test that failed with this in its output is invalid")
    ap.add_argument("--skip", type=int, default=0, help="leave out the first N tests: they were run before")
    ap.add_argument("--take", type=int, help="run at most N tests, when a set is shared between victims")
    ap.add_argument("--only")
    a = ap.parse_args()
    tests = [t for t in json.loads(pathlib.Path(a.attacks).read_text()) if t["split"] == a.set]
    if a.only:
        tests = [t for t in tests if re.search(a.only, t["technique"] + " " + t["id"])]
    tests = tests[a.skip:][:a.take]
    v = Victim(a.ssh, a.recover)
    v.raw(f"mkdir -p {ATOMICS}/../ExternalPayloads")
    log = {"set": a.set, "delivery": a.delivery, "started": time.time() + v.offset, "windows": []}

    def save():
        log["recoveries"], log["clock_fixes"] = v.recoveries, v.clock_fixes
        pathlib.Path(a.out).write_text(json.dumps(log, indent=1))

    def window(kind, shell, script, **extra):
        rc, out, t0, t1 = v.run(shell, a.prefix + script, a.delivery, a.timeout)
        time.sleep(a.tail)
        w = {"kind": kind, "start": t0, "end": t1 + a.tail, "rc": rc, "out_tail": out[-600:], "script": script, **extra}
        log["windows"].append(w)
        return w, out

    for i, t in enumerate(tests):
        if a.empty_every and i % a.empty_every == 0:
            window("empty", "sh", a.empty_script)
            time.sleep(a.gap)
        pre = prerequisites(v, t)
        if pre:
            time.sleep(a.gap)
        shell = "bash" if t["executor"] == "bash" else "sh"
        w, out = window(t.get("kind", "attack"), shell, fill(t["command"], t["inputs"]), id=t["id"], technique=t["technique"],
                        name=t["name"], prereqs=pre)
        failed = w["rc"] not in (0, "timeout")
        w["valid"] = (all(pre) and w["rc"] not in (126, 127) and not (a.strict_exit and failed)
                      and not (a.invalid_if and failed and re.search(a.invalid_if, out)))
        w["answered_after"] = w["kind"] == "benign" and w["rc"] not in (255, "timeout") or v.alive()
        if w["kind"] != "benign" or w["rc"] == "timeout":
            v.raw(END_SESSIONS, timeout=20)
        if t["cleanup"]:
            v.run(shell, fill(t["cleanup"], t["inputs"]), "stdin", 45)
            v.alive()
        if w["kind"] != "benign":
            v.fix_clock()
        save()
        print(f"{i + 1}/{len(tests)} {t['technique']} rc={w['rc']} valid={w['valid']}", flush=True)
        time.sleep(a.gap)
    log["finished"] = time.time() + v.offset
    save()


if __name__ == "__main__":
    main()
