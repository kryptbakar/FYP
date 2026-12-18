"""Exec coverage (item 49): what the frozen rules would detect with complete process telemetry.

On the laptop, the agent can only poll /proc: Docker Desktop's kernel lacks the process-event
connector. So the measured run (score.py) mixes two gaps: telemetry that was never collected,
and rules that do not match. This separates them. Each test's exact rendered command from
the measured run's runlog.json is replayed in a throwaway victim container under
`strace -f -e execve`. That records every program start with its argv, which is what the
agent's netlink source reports on a lab VM. The trace becomes process_event documents, and
the same rules run on them.

The result is a counterfactual for process-based detection, not a measured end-to-end run:
no shipping or detection latency is involved. It is reported beside the measured run, never
instead of it.

  python3 exec_coverage.py collect RUNLOG OUT_DIR      # host: docker + strace
  python   exec_coverage.py score   OUT_DIR            # inside the intel-enricher image
"""
import gzip
import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

C = "vyrexsim-trace"
IMAGE = os.environ.get("SIM_VICTIM_IMAGE", "vyrex-sim-victim:local")
SETUP = r"""
mkdir -p /root/.ssh /var/spool/cron/crontabs /srv/payloads
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOsim sim' > /root/.ssh/authorized_keys
touch /var/log/messages /var/log/security /var/spool/cron/root
printf 'ls -la\nssh admin@10.0.0.7\nmysql -u app -p\n' > /root/.bash_history
printf '#!/bin/bash\necho "Hello From Atomic Red Team"\n' > /srv/payloads/atomic.sh
(cd /srv/payloads && nohup python3 -m http.server 8000 >/dev/null 2>&1 &)
/usr/sbin/cron
"""


# ------------------------------------------------------------------------------ collect --
def collect(runlog: Path, out: Path) -> None:
    log = json.loads(runlog.read_text())
    ip = log["attacker_ip"]
    subprocess.run(["docker", "rm", "-f", C], capture_output=True)
    subprocess.run(["docker", "run", "-d", "--name", C, "--cap-add", "SYS_PTRACE", "--network", "none",
                    "--entrypoint", "sleep", IMAGE, "infinity"], check=True, capture_output=True)
    try:
        subprocess.run(["docker", "exec", "-i", C, "bash", "-s"], input=SETUP, text=True, check=True)
        time.sleep(1)
        jobs = [(f"b{j:02d}", "bash", c["cmd"].replace("{attacker_ip}", "127.0.0.1"))
                for j, c in enumerate(log["baseline"]["commands"])]
        jobs += [(f"t{i:02d}", t["shell"], t["command"].replace(ip, "127.0.0.1"))
                 for i, t in enumerate(log["tests"])]
        subprocess.run(["docker", "exec", C, "mkdir", "-p", "/trace"], check=True)
        for name, shell, cmd in jobs:
            subprocess.run(["docker", "exec", "-i", C, "timeout", "300", "strace", "-f", "-qq", "-s", "4096",
                            "-e", "trace=execve,clone,clone3,fork,vfork", "-o", f"/trace/{name}", shell, "-s"],
                           input=cmd, text=True, capture_output=True)
            print(f"traced {name}", flush=True)
        (out / "exec-traces").mkdir(parents=True, exist_ok=True)
        subprocess.run(["docker", "cp", f"{C}:/trace/.", str(out / "exec-traces")], check=True)
        for t in (out / "exec-traces").iterdir():
            if t.suffix != ".gz":
                t.with_name(t.name + ".gz").write_bytes(gzip.compress(t.read_bytes(), 9))
                t.unlink()
    finally:
        subprocess.run(["docker", "rm", "-f", C], capture_output=True)


# -------------------------------------------------------------------------------- parse --
_STR = re.compile(r'"((?:[^"\\]|\\.)*)"')
_EXEC = re.compile(r'^(\d+)\s+execve\("((?:[^"\\]|\\.)*)", \[(.*?)\](?:\.\.\.)?, ')
_RESUMED_EXEC = re.compile(r'^(\d+)\s+<\.\.\. execve resumed>.*= (-?\d+)')
_FORK = re.compile(r'^(\d+)\s+(?:clone3?|v?fork)\(.*= (\d+)')
_FORK_RESUMED = re.compile(r'^(\d+)\s+<\.\.\. (?:clone3?|v?fork) resumed>.*= (\d+)')


def _unescape(s: str) -> str:
    return s.encode("latin-1", "backslashreplace").decode("unicode_escape", "replace")


def parse_trace(text: str) -> list[dict]:
    """process_event payloads, in order, from one `strace -f -e execve,clone...` output."""
    parent, exe, cmd, pending, out = {}, {}, {}, {}, []

    def commit(pid, path, argv):
        pp = parent.get(pid)
        p = {"action": "exec", "pid": pid, "ppid": pp or 0, "name": Path(path).name[:15], "exe": path,
             "cmdline": " ".join(argv), "cwd": "/root", "user": "root", "uid": 0}
        if pp in exe:
            p.update(parent_exe=exe[pp], parent_name=Path(exe[pp]).name[:15], parent_cmdline=cmd[pp])
        else:  # the session shell: started by sshd in the measured run
            p.update(parent_exe="/usr/sbin/sshd", parent_name="sshd", parent_cmdline="sshd: root@notty")
        exe[pid], cmd[pid] = path, " ".join(argv)
        out.append(p)

    for line in text.splitlines():
        if m := _FORK.match(line) or _FORK_RESUMED.match(line):
            child, par = int(m.group(2)), int(m.group(1))
            parent[child] = par
            if par in exe:
                exe[child], cmd[child] = exe[par], cmd[par]
        elif m := _EXEC.match(line):
            pid, path = int(m.group(1)), _unescape(m.group(2))
            argv = [_unescape(a) for a in _STR.findall(m.group(3))]
            if line.rstrip().endswith("<unfinished ...>"):
                pending[pid] = (path, argv)
            elif line.rstrip().endswith("= 0"):
                commit(pid, path, argv)
        elif m := _RESUMED_EXEC.match(line):
            pid = int(m.group(1))
            if pid in pending and m.group(2) == "0":
                commit(pid, *pending.pop(pid))
    return out


# -------------------------------------------------------------------------------- score --
def score(out: Path) -> None:
    import httpx
    sys.path.insert(0, "/repo/services/intel-enricher")
    import importlib.util
    import sigma_eval as se
    spec = importlib.util.spec_from_file_location("ws", "/repo/services/workers/storage.py")
    ws = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ws)

    os_url = os.environ.get("OS_URL", "http://opensearch:9200")
    log = json.loads((out / "runlog.json").read_text())
    measured = json.loads((out / "result.json").read_text())["tests"]
    events = {}  # traces are kept gzipped in the evidence directory; plain files also work
    for t in sorted((out / "exec-traces").iterdir()):
        raw = gzip.decompress(t.read_bytes()) if t.suffix == ".gz" else t.read_bytes()
        events[t.name.removesuffix(".gz")] = parse_trace(raw.decode("utf-8", "replace"))
    index = f"attacksim-exec-{uuid.uuid4().hex[:8]}"
    assert httpx.put(f"{os_url}/{index}", json=ws._OS_INDEX_BODY, timeout=30).status_code < 300
    try:
        lines = []
        for host, evs in events.items():
            for p in evs:
                lines += ['{"index": {}}', json.dumps({
                    "event_id": str(uuid.uuid4()), "agent_id": "trace", "kind": "process_event",
                    "host": {"host_id": host, "hostname": host},
                    "collected_at": "2026-12-18T00:00:00Z", "ingested_at": "2026-12-18T00:00:00Z",
                    "payload": p})]
        r = httpx.post(f"{os_url}/{index}/_bulk?refresh=true", content="\n".join(lines) + "\n",
                       headers={"Content-Type": "application/x-ndjson"}, timeout=120)
        assert r.status_code < 300 and not r.json()["errors"], r.text[:300]
        rules, _ = se.load_rules(Path("/repo/services/intel-enricher/rules"))
        hits: dict[str, set] = {}
        for rule in rules:
            if rule["meta"].get("logsource", {}).get("category") != "process_creation":
                continue
            field = se.agg_field(os_url, index, rule["subject"])
            for q in rule["queries"]:
                body = se.search_body(q, field, False, None)
                res = httpx.post(f"{os_url}/{index}/_search", json=body, timeout=60).json()
                for f in se.findings_from(rule, q, res.get("aggregations", {})):
                    hits.setdefault(f["asset_id"], set()).add(
                        f"{f['rule_id']} {f['title'].split(' [')[0].removeprefix('Sigma: ')} ({f['severity']})"
                        + ("" if not f["attack"] else f" {f['attack']}"))
    finally:
        httpx.delete(f"{os_url}/{index}", timeout=30)

    rows = []
    for i, t in enumerate(log["tests"]):
        host = f"t{i:02d}"
        m = measured[i]
        ex = sorted(hits.get(host, ()))
        tm = any((h.rsplit(" ", 1)[-1].split(".")[0] == t["technique"].split(".")[0]) for h in ex)
        rows.append({"technique": t["technique"], "name": t["name"], "execs": len(events.get(host, [])),
                     "measured": m["detected"], "exec_rules": ex, "exec_detected": bool(ex),
                     "exec_technique_match": tm, "combined": m["detected"] or bool(ex)})
    base = {h: sorted(v) for h, v in hits.items() if h.startswith("b")}
    base_loud = {h: [x for x in v if "(LOW)" not in x and "(INFO)" not in x] for h, v in base.items()}
    summary = {"techniques": len(rows), "measured": sum(r["measured"] for r in rows),
               "exec_rules": sum(r["exec_detected"] for r in rows),
               "combined": sum(r["combined"] for r in rows),
               "combined_technique_match": sum((r["measured"] or r["exec_technique_match"]) for r in rows),
               "baseline_commands": len(log["baseline"]["commands"]),
               "baseline_flagged": len(base), "baseline_flagged_medium_plus": sum(bool(v) for v in base_loud.values()),
               "baseline_rules": base}
    (out / "exec-coverage.json").write_text(json.dumps({"summary": summary, "tests": rows}, indent=1))
    s = summary
    md = [f"# Exec coverage (counterfactual): {s['combined']}/{s['techniques']} with complete process telemetry",
          "",
          f"- Measured end to end on the laptop (poll mode): {s['measured']}/{s['techniques']}.",
          f"- Process rules on the strace record of each test (what the agent's netlink source reports on a "
          f"lab VM): {s['exec_rules']}/{s['techniques']}.",
          f"- Either: **{s['combined']}/{s['techniques']} ({s['combined'] / s['techniques']:.0%})**; with the "
          f"test's own technique (or parent): {s['combined_technique_match']}.",
          f"- Baseline under the same tracing: {s['baseline_flagged']} of {s['baseline_commands']} routine commands "
          f"flagged, {s['baseline_flagged_medium_plus']} at medium or above.",
          "", "| # | ATT&CK | Atomic test | Programs started | Measured | Process rules on the exec record |",
          "|---|---|---|---|---|---|"]
    for i, r in enumerate(rows, 1):
        md.append(f"| {i} | {r['technique']} | {r['name']} | {r['execs']} | {'yes' if r['measured'] else 'no'} | "
                  f"{'<br>'.join(r['exec_rules']) or '**none**'} |")
    if base:
        md += ["", "Baseline commands flagged under complete process telemetry:", ""]
        md += [f"- {log['baseline']['commands'][int(h[1:])]['cmd']}: {', '.join(v)}" for h, v in sorted(base.items())]
    (out / "exec-coverage.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    if sys.argv[1] == "collect":
        collect(Path(sys.argv[2]), Path(sys.argv[3]))
    elif sys.argv[1] == "score":
        score(Path(sys.argv[2]))
    else:
        raise SystemExit(__doc__)
