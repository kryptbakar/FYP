"""The lab runner, with fake steps: failure, timeout, resume, overlap, clean-up and an honest report."""
from __future__ import annotations

import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import time

import pytest

LAB = pathlib.Path(__file__).resolve().parents[1]
ROOT = LAB.parents[1]
sys.path.insert(0, str(LAB))
import collect  # noqa: E402


@pytest.fixture
def lab(tmp_path):
    steps = tmp_path / "steps"
    steps.mkdir()
    env = os.environ | {"LAB_STEPS_DIR": str(steps), "LAB_RUNS_DIR": str(tmp_path / "runs"), "LAB_HOME": str(tmp_path / "home"),
                        "LAB_LOCK": str(tmp_path / "lock"), "LAB_TICK_S": "0.05", "LAB_GRACE_S": "0.3", "LAB_DISK_RESERVE_GB": "0",
                        "LAB_DISK_FLOOR_GB": "0", "MARK": str(tmp_path / "mark")}

    class L:
        dir, runs = steps, tmp_path / "runs"
        mark = tmp_path / "mark"

        def step(self, sid, run, **kw):
            d = {"id": sid, "title": sid, "group": "fake", "run": run, "minutes": "unknown", "timeout_minutes": 1} | kw
            (steps / f"{sid}.yaml").write_text(json.dumps(d))

        def start(self, *args):
            return subprocess.Popen([sys.executable, str(LAB / "lab.py"), *args], env=env, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True)

        def __call__(self, *args):
            p = self.start(*args)
            return p.communicate(timeout=60)[0], p.returncode

        def state(self, name="r"):
            return {k: v["status"] for k, v in json.loads((self.runs / name / "state.json").read_text())["steps"].items()}

        def marks(self):
            return self.mark.read_text().split() if self.mark.exists() else []
    return L()


def test_a_failure_does_not_stop_the_rest_and_a_dependent_step_is_not_run(lab):
    lab.step("a", "exit 3", order=1, cleanup="echo cleaned-a >> $MARK")
    lab.step("b", "echo b >> $MARK", order=2)
    lab.step("c", "echo c >> $MARK", order=3, after=["a"])
    lab("run", "--run", "r")
    st = lab.state()
    assert st["a"] == "failed" and st["b"] == "ok" and st["c"] not in ("ok", "failed")
    assert lab.marks() == ["cleaned-a", "b"]


def test_a_hanging_step_is_stopped_with_its_children_and_cleaned(lab):
    lab.step("hang", "sleep 300 & echo $! > $MARK.pid; wait", timeout_minutes=0.01, cleanup="echo cleaned >> $MARK")
    t = time.monotonic()
    lab("run", "--run", "r")
    assert lab.state()["hang"] == "timeout" and time.monotonic() - t < 20 and lab.marks() == ["cleaned"]
    child = int(pathlib.Path(f"{lab.mark}.pid").read_text())
    time.sleep(0.2)
    with pytest.raises(ProcessLookupError):
        os.kill(child, 0)


def test_a_killed_runner_resumes_and_picks_up_the_step_still_running(lab):
    lab.step("one", "echo one >> $MARK", order=1)
    lab.step("two", "echo two >> $MARK; for i in $(seq 300); do [ -e $MARK.go ] && break; sleep 0.1; done", order=2)
    p = lab.start("run", "--run", "r")
    for _ in range(1200):
        if "two" in lab.marks():
            break
        time.sleep(0.05)
    p.send_signal(signal.SIGKILL)
    p.wait()
    pathlib.Path(f"{lab.mark}.go").touch()
    out, _ = lab("run", "--resume", "--run", "r")
    assert lab.state() == {"one": "ok", "two": "ok"}, out
    assert lab.marks() == ["one", "two"]


@pytest.mark.parametrize("moment", ["before the step started", "before its process was noted", "after the restart of the machine"])
def test_a_runner_killed_at_the_worst_moment_can_still_continue(lab, moment):
    """Between noting an attempt and noting its process. Such a run could not be continued at all."""
    lab.step("one", "echo one >> $MARK; for i in $(seq 300); do [ -e $MARK.go ] && break; sleep 0.1; done", order=1)
    p = lab.start("run", "--run", "r")
    state = lab.runs / "r" / "state.json"
    for _ in range(1200):
        if lab.marks() and json.loads(state.read_text())["steps"]["one"]["attempts"][-1]["proc"]["pid"]:
            break
        time.sleep(0.05)
    p.send_signal(signal.SIGKILL)
    p.wait()
    d = json.loads(state.read_text())
    a = d["steps"]["one"]["attempts"][-1]
    real = a["proc"]["pid"]
    a["proc"] = {"pid": 0, "started": "", "boot": a["proc"]["boot"]}       # what the file says at that moment
    if moment != "before its process was noted":
        os.killpg(real, signal.SIGKILL)
        lab.mark.unlink()
        if moment == "before the step started":
            (lab.runs / "r" / a["dir"] / "exit-code.pid").unlink()
        else:
            a["proc"]["boot"] = "an earlier start"
            (lab.runs / "r" / a["dir"] / "exit-code.pid").write_text(str(os.getpid()))    # that number is someone else now
    state.write_text(json.dumps(d))
    pathlib.Path(f"{lab.mark}.go").touch()
    out, _ = lab("run", "--resume", "--run", "r")
    if moment == "after the restart of the machine":
        assert lab.state() == {"one": "interrupted"}, out      # cut off, said so, and the other program still lives
        out, _ = lab("run", "--resume", "--run", "r")
    assert lab.state() == {"one": "ok"}, out
    assert lab.marks() == ["one"]


def test_the_rest_of_the_steps_can_join_a_run_later(lab):
    """The lab day: first `--only tests`, then overnight everything else. Finished steps are not repeated."""
    for i, s in enumerate(("build", "speed", "night", "last")):
        lab.step(s, f"echo {s} >> $MARK", order=i, group=s, **({"after": ["build"]} if i else {}))
    lab("run", "--run", "r", "--only", "build")
    lab("run", "--run", "r", "--resume")
    assert lab.marks() == ["build"]                                  # a plain --resume adds nothing
    lab("run", "--run", "r", "--resume", "--only", "speed")
    assert lab.marks() == ["build", "speed"]
    lab("run", "--run", "r", "--resume", "--all")
    assert lab.marks() == ["build", "speed", "night", "last"] and set(lab.state().values()) == {"ok"}
    assert lab("run", "--all")[1] == 2                               # without --resume it means nothing


def test_steps_that_share_a_resource_never_overlap_and_others_may(lab):
    body = "echo +{0} >> $MARK; sleep 0.6; echo -{0} >> $MARK"
    lab.step("x1", body.format("x"), uses=["gpu"])
    lab.step("x2", body.format("x"), uses=["gpu"])
    lab.step("y", body.format("y"), uses=["net:y"])
    lab("run", "--run", "r", "--jobs", "3")
    x = [m for m in lab.marks() if m[1] == "x"]
    assert x == ["+x", "-x", "+x", "-x"]
    assert lab.marks().index("+y") < lab.marks().index("-x")


def test_two_runs_at_once_are_refused(lab):
    lab.step("slow", "echo s >> $MARK; sleep 3")
    p = lab.start("run", "--run", "r")
    while not lab.marks():
        time.sleep(0.05)
    out, rc = lab("run", "--run", "other")
    assert rc != 0 and "another lab run is active" in out
    p.wait()


def test_the_report_judges_only_what_was_measured(lab):
    ms = [{"id": i, "requirement": "NFR-X-01", "what": i, "op": "<=", "limit": 10} for i in ("good", "bad", "gone")]
    lab.step("m", 'echo \'{"good": 4, "bad": 40}\' > "$STEP_OUT/measurements.json"', measures=ms)
    lab("run", "--run", "r")
    out, _ = lab("report", "--run", "r")
    text = out + "".join(p.read_text() for p in (lab.runs / "r").glob("*.md"))
    row = {i: next(ln for ln in text.splitlines() if ln.startswith("|") and f" {i} " in ln).lower() for i in ("good", "bad", "gone")}
    assert "not met" not in row["good"] and "met" in row["good"]
    assert "not met" in row["bad"] and "not measured" in row["gone"]


def test_an_unmet_need_blocks_with_a_reason(lab):
    lab.step("n", "echo n >> $MARK", needs={"commands": ["no-such-command-xyz"]})
    out, _ = lab("run", "--run", "r")
    assert lab.state()["n"] == "blocked" and "no-such-command-xyz" in out and not lab.marks()


def test_the_shipped_steps_are_valid():
    r = subprocess.run([sys.executable, str(LAB / "lab.py"), "check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def patterns(step, name):
    """The collect patterns a shipped step uses, taken from its own command."""
    import re

    import yaml
    run = yaml.safe_load((LAB / f"steps.d/{step}.yaml").read_text())["run"]
    return [p.replace("'", "", 2) for p in re.findall(r"(\S+='[^']+')", run) if p.startswith(name)]


@pytest.mark.parametrize("step,name,recorded,want", [
    ("ingest-throughput", "stored_rate", "eval/bench/perf-20261130/b1.txt", 1452.8),
    ("ingest-throughput", "lost", "eval/bench/perf-20261130/b1.txt", 0),
    ("ingest-latency", "p95", "eval/bench/perf-20261130/b2-after-fix.txt", 84),
    ("ingest-latency", "lost", "eval/bench/perf-20261130/b2-after-fix.txt", 0),
    ("soak-24h", "growth_pct", "eval/results/soak-20261219-6h/report.md", -11.3),
    ("soak-24h", "lost", "eval/results/soak-20261219-6h/report.md", 0),
    ("soak-24h", "minutes", "eval/results/soak-20261219-6h/report.md", 213),
    ("k3s-restore", "rto_s", "eval/results/k3d-restore-drill-plugin-20261218/result.md", 63),
    ("k3s-restore", "failed", "eval/results/k3d-restore-drill-plugin-20261218/result.md", 0),
    ("k3s-availability", "drain_failed", "eval/results/k3d-availability-20261218/result.md", 0),
    ("k3s-availability", "node_loss_window_s", "eval/results/k3d-availability-20261218/result.md", 54),
    ("attack-sim", "coverage", "eval/results/attack-sim-20261219-posthoc/result.json", 0.276)])
def test_the_patterns_read_real_recorded_output(step, name, recorded, want):
    values, _ = collect.extract((ROOT / recorded).read_text(), patterns(step, name))
    assert values[name] == want


def test_a_pattern_that_matches_nothing_writes_nothing():
    assert collect.extract("no numbers here", ["p95=p95=(\\d+)"]) == ({}, {})


# ---------------------------------------------------------------- the first hour on a new server
def shipped():
    import yaml
    return {f.stem: yaml.safe_load(f.read_text()) for f in (LAB / "steps.d").glob("*.yaml")}


def test_every_script_a_step_calls_exists_and_gets_the_arguments_it_demands():
    """`matcher` called run_bench.sh without its folder, and would have stopped in the first second."""
    makefile = (ROOT / "Makefile").read_text()
    for sid, s in shipped().items():
        run = " ".join(s["run"].split())
        for target in re.findall(r"\bmake ((?:[a-z][a-z0-9-]+ ?)+)", run):
            for t in target.split():
                assert re.search(rf"^{t}:", makefile, re.M), f"{sid}: no make target {t}"
        for m in re.finditer(r"(?:bash|\"?python3?\}?\"?) ([\w./-]+\.(?:sh|py))((?: (?:\"[^\"]*\"|[^\s|&;}]+))*)", run):
            script = ROOT / m[1]
            assert script.exists(), f"{sid}: {m[1]} does not exist"
            demanded = [int(n) for n in re.findall(r"\$\{(\d):\?", script.read_text())]
            given = [a for a in m[2].split() if not re.match(r"\d?>", a)]
            assert len(given) >= max(demanded, default=0), f"{sid}: {m[1]} wants {max(demanded)} argument(s)"


def test_a_step_that_talks_to_the_stack_says_so():
    """On a new server a missing `stack: true` means: started before there is a database."""
    needs_it = re.compile(r"docker exec \"?\$P-|vyrex_default|\$\{P\}_default|vyrex-api-1")
    for sid, s in shipped().items():
        texts = [s["run"]]
        for target in re.findall(r"\bmake ([a-z][a-z0-9-]+)", s["run"]):
            m = re.search(rf"^{target}:.*\n((?:\t.*\n)+)", (ROOT / "Makefile").read_text(), re.M)
            texts.append(m[1] if m else "")
        scripts = {x for t in texts for x in re.findall(r"[\w./-]+\.sh", t)}
        if sid != "stack-up" and any(needs_it.search((ROOT / x).read_text()) for x in scripts if (ROOT / x).exists()):
            assert (s.get("needs") or {}).get("stack"), f"{sid} uses the running stack"
            assert s.get("after"), f"{sid} must come after the stack"


def test_the_real_feeds_are_loaded_before_the_comparison_that_needs_them():
    s = shipped()
    assert "--nvd-full" in s["feeds"]["run"] and s["matcher"]["after"] == ["feeds"] and s["ghost"]["after"] == ["matcher"]
    assert s["stack-up"]["order"] < s["test-suites"]["order"] < s["feeds"]["order"]


def test_fresh_passwords_are_random_and_an_existing_file_is_kept(tmp_path, capsys):
    import make_env
    (tmp_path / ".env.example").write_text((ROOT / ".env.example").read_text())
    assert make_env.main(tmp_path) == 0
    first = (tmp_path / ".env").read_text()
    said = capsys.readouterr().out
    values = [l.split("=", 1)[1] for l in first.splitlines() if re.match(r"[A-Z0-9_]*(PASSWORD|TOKEN|HMAC_KEY)=.", l)]
    assert len(values) >= 10 and len(set(values)) == len(values) and not re.search(r"^[A-Z0-9_]+=change_me", first, re.M | re.I)
    assert "BIND_ADDR=127.0.0.1" in first and not any(v in said for v in values)
    assert "\nINTEL_LOOP_SEC=5\n" in first      # detection runs all the time: step defense-drill needs it
    assert (tmp_path / ".env").stat().st_mode & 0o777 == 0o600
    make_env.main(tmp_path)
    assert (tmp_path / ".env").read_text() == first


def test_preflight_judges_the_settings_file():
    import make_env
    import preflight
    level = lambda env, name: {r[1]: r[0] for r in preflight.settings(env)}.get(name)
    parse = lambda text: dict(re.findall(r"^([A-Z0-9_]+)=(.*?)\s*$", text, re.M))
    example = (ROOT / ".env.example").read_text()
    fresh = parse(make_env.fill(example)[0])
    assert preflight.settings({})[0][0] == "FIX"
    assert level(parse(example), "passwords") == "FIX" and level(parse(example), "open to the network") == "FIX"
    assert level(fresh, "passwords") == "OK" and level(fresh, "open to the network") == "OK"
    assert level(fresh | {"BIND_ADDR": "0.0.0.0"}, "open to the network") == "FIX"
    assert level(fresh | {"BIND_ADDR": "0.0.0.0", "API_AUTH_REQUIRED": "true"}, "open to the network") == "OK"
    missing = dict(fresh); del missing["NATS_EDGE_PASSWORD"]      # falls back to the public default in the compose file
    assert level(missing, "passwords") == "FIX"


def test_preflight_notices_a_missing_or_changed_forecast(tmp_path):
    import hashlib
    import preflight
    day, body = "2026-12-01", b"ranking"
    (tmp_path / "forecasts" / day).mkdir(parents=True)
    (tmp_path / "forecasts" / "LEDGER.md").write_text(f"| {day} | {day} | 1 | `{hashlib.sha256(body).hexdigest()}` | `{'0' * 64}` | `x` |\n")
    assert preflight.forecasts(tmp_path)[0][0] == "FIX"
    f = tmp_path / "forecasts" / day / "ranking.csv.gz"
    f.write_bytes(b"other")
    assert preflight.forecasts(tmp_path)[0][0] == "FIX"
    f.write_bytes(body)
    assert preflight.forecasts(tmp_path)[0][0] == "OK"


def test_preflight_runs_and_every_problem_has_a_fix():
    p = subprocess.run([sys.executable, str(LAB / "lab.py"), "preflight", "--json"], capture_output=True, text=True, timeout=120)
    rows = json.loads(p.stdout)
    assert p.returncode == (1 if any(r["level"] == "FIX" for r in rows) else 0)
    assert all(r["fix"] for r in rows if r["level"] != "OK") and {"processor", "programs", "Docker", "passwords"} <= {r["name"] for r in rows} | {"passwords"}


def test_the_ladder_does_not_call_a_run_without_results_a_success(tmp_path):
    env = os.environ | {"URL": "http://127.0.0.1:9", "OUT": str(tmp_path / "out"), "MODELS": "m"}
    p = subprocess.run(["bash", str(LAB / "llm-ladder.sh")], env=env, capture_output=True, text=True, timeout=60)
    assert p.returncode != 0 and "no model server answers" in p.stdout


def test_a_laptop_gets_its_own_certificate_and_the_server_a_new_name(tmp_path):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "gen-certs.sh").write_text((ROOT / "scripts" / "gen-certs.sh").read_text())
    def gen(*args, **env):
        return subprocess.run(["bash", str(tmp_path / "scripts" / "gen-certs.sh"), *args], env=os.environ | env, capture_output=True, text=True, timeout=120)
    certs = tmp_path / "certs"
    assert gen().returncode == 0
    before = {f.name: f.read_bytes() for f in certs.iterdir()}
    assert gen(SERVER_NAMES="10.0.0.5 vyrex.lab").returncode == 0
    changed = {f.name for f in certs.iterdir() if f.read_bytes() != before.get(f.name)}
    assert changed == {"server.crt", "server.key"}
    text = subprocess.run(["openssl", "x509", "-in", str(certs / "server.crt"), "-noout", "-text"], capture_output=True, text=True).stdout
    assert "10.0.0.5" in text and "vyrex.lab" in text and "ingest-edge" in text
    assert gen("agent", "laptop-1").returncode == 0
    ok = subprocess.run(["openssl", "verify", "-CAfile", str(certs / "ca.crt"), str(certs / "laptop-1.crt")], capture_output=True, text=True)
    assert ok.returncode == 0 and gen("agent", "../x").returncode == 2 and gen(SERVER_NAMES="a;b").returncode == 2
