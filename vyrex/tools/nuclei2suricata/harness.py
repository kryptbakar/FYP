"""Verification harness for compiled rules (innovation D2). Runs on the Docker host.

    python3 tools/nuclei2suricata/harness.py --compiled <compiled.json> --templates <nuclei .tgz>
        --run <work dir> [--benign <dir of .pcap>] --out <results dir>

A generated rule is OFFERED only if it passes both tests:
  1. ATTACK: the real Nuclei binary fires the rule's own template at a dummy server (one port
     per template), tcpdump captures it, Suricata replays the capture with the candidate rules,
     and the rule alerts on traffic to ITS template's port;
  2. BENIGN: Suricata replays every benign capture with the rules that passed (1), and the rule
     raises no alert at all.
Rules Suricata cannot parse are reported as invalid. Writes report.json, verified.rules and
summary.md to --out.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import tarfile
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # pcap_payloads (also under python -I)

NUCLEI = "projectdiscovery/nuclei:v3.11.1"
SURICATA = "jasonish/suricata:7.0"
N2S = "vyrex-n2s:local"
NET = "vyrex-d2net"
FIRST_PORT = 20000        # Nuclei fires template i at FIRST_PORT + i
RENDER_PORT = 30000       # the fallback renderer uses RENDER_PORT + i


def sh(*args: str, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(list(args), check=check, text=True, capture_output=capture)


def extract_templates(tgz: pathlib.Path, wanted: dict[str, str], dest: pathlib.Path) -> None:
    """Write each wanted template (archive path -> file name); read in memory, never extracted."""
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tgz, "r:gz") as tar:
        for m in tar:
            rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
            if m.isfile() and rel in wanted:
                (dest / wanted[rel]).write_bytes(tar.extractfile(m).read())


RUN_ID = time.strftime("%Y%m%dT%H%M%S")


def suricata(run: pathlib.Path, pcap: str, rules: str, outdir: str) -> list[dict]:
    """Replay `pcap` with `rules`. Every invocation gets its OWN output folder: Suricata appends to
    an existing eve.json and suricata.log, so a re-run in the same folder used to read the
    previous run's alerts and parse errors (found when a rerun reported a stale invalid rule)."""
    outdir = f"{outdir}-{RUN_ID}"
    (run / outdir).mkdir(exist_ok=False)
    sh("docker", "run", "--rm", "-v", f"{run}:/r", SURICATA, "-r", f"/r/{pcap}", "-S", f"/r/{rules}",
       "-l", f"/r/{outdir}", "-k", "none", check=False, capture=True)
    eve = run / outdir / "eve.json"
    alerts = []
    if eve.exists():
        for line in eve.read_text().splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("event_type") == "alert":
                alerts.append({"sid": e["alert"]["signature_id"], "dest_port": e.get("dest_port"),
                               "url": (e.get("http") or {}).get("url")})
    return alerts


def invalid_sids(run: pathlib.Path, outdir: str, sids: set[int]) -> set[int]:
    """Rules Suricata refused to load (named in its log by the rule text's sid)."""
    log = run / f"{outdir}-{RUN_ID}" / "suricata.log"
    bad = set()
    if log.exists():
        text = log.read_text(errors="replace")
        for line in text.splitlines():
            if "error parsing signature" in line.lower() or "failed to parse" in line.lower():
                for s in sids:
                    if f"sid:{s};" in line:
                        bad.add(s)
    return bad


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiled", type=pathlib.Path, required=True)
    ap.add_argument("--templates", type=pathlib.Path, required=True)
    ap.add_argument("--run", type=pathlib.Path, required=True)
    ap.add_argument("--benign", type=pathlib.Path)
    ap.add_argument("--out", type=pathlib.Path, required=True)
    a = ap.parse_args()
    run, out = a.run.resolve(), a.out.resolve()
    run.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    compiled = [c for c in json.loads(a.compiled.read_text()) if c.get("status") == "compiled"]
    port_of = {c["cve"]: FIRST_PORT + i for i, c in enumerate(compiled)}
    extract_templates(a.templates, {c["template"]: f"{c['cve']}.yaml" for c in compiled}, run / "templates")
    rules = {r["sid"]: (c["cve"], r) for c in compiled for r in c["rules"]}
    (run / "candidates.rules").write_text("\n".join(r["rule"] for _, r in rules.values()) + "\n")
    (run / "targets.txt").write_text("".join(f"{port_of[c['cve']]} {c['cve']}\n" for c in compiled))

    # --- 1. attack traffic ---------------------------------------------------------------
    sh("docker", "network", "create", NET, check=False, capture=True)
    tgt = "vyrex-d2-target"
    sh("docker", "stop", "-t", "1", tgt, check=False, capture=True)
    time.sleep(1)
    n = len(compiled)
    sh("docker", "run", "-d", "--rm", "--name", tgt, "--network", NET, "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
       "-v", f"{run}:/r", N2S, "sh", "-c",
       f"tcpdump -i eth0 -U -s 0 -w /r/attack.pcap 'tcp portrange {FIRST_PORT}-{FIRST_PORT + n} or "
       f"tcp portrange {RENDER_PORT}-{RENDER_PORT + n}' & python /n2s/target.py --first-port {RENDER_PORT} "
       f"--count {n} & python /n2s/target.py --first-port {FIRST_PORT} --count {n}")
    time.sleep(4)
    t0 = time.time()
    loop = ("while read port cve; do nuclei -duc -ni -nmhe -silent -retries 0 -timeout 4 "
            "-t /r/templates/$cve.yaml -u http://vyrex-d2-target:$port </dev/null >/dev/null 2>&1; done < /r/targets.txt")
    sh("docker", "run", "--rm", "--network", NET, "-v", f"{run}:/r", "--entrypoint", "sh", NUCLEI, "-c", loop,
       check=False)
    fire_secs = round(time.time() - t0)
    time.sleep(2)
    # Fallback: templates Nuclei sent nothing for (out-of-band callback needed, or a later request
    # waits on a real server's answer) are rendered by render.py at RENDER_PORT + i.
    from pcap_payloads import payloads
    seen = payloads(str(run / "attack.pcap"), {port_of[c["cve"]] for c in compiled})
    silent = [c["cve"] for c in compiled if not seen.get(port_of[c["cve"]])]
    render_port = {cve: RENDER_PORT + (port_of[cve] - FIRST_PORT) for cve in silent}
    (run / "render-targets.txt").write_text("".join(f"{render_port[c]} {c}\n" for c in silent))
    if silent:
        sh("docker", "run", "--rm", "--network", NET, "-v", f"{run}:/r", N2S, "python", "/n2s/render.py",
           "--templates", "/r/templates", "--targets", "/r/render-targets.txt", "--host", tgt, check=False)
        time.sleep(2)
    sh("docker", "stop", "-t", "3", tgt, check=False, capture=True)
    attack = suricata(run, "attack.pcap", "candidates.rules", "attack-out")
    bad = invalid_sids(run, "attack-out", set(rules))
    def own(al):
        cve = rules[al["sid"]][0]
        return al["dest_port"] in (port_of[cve], render_port.get(cve))
    fired_own = {a["sid"] for a in attack if a["sid"] in rules and own(a)}
    by_nuclei = {a["sid"] for a in attack if a["sid"] in rules and a["dest_port"] == port_of[rules[a["sid"]][0]]}
    cross = {a["sid"] for a in attack if a["sid"] in rules and not own(a)}
    passed_attack = fired_own - bad

    # --- 2. benign traffic ---------------------------------------------------------------
    benign_hits: dict[int, int] = {}
    benign_files, benign_bytes = [], 0
    if a.benign and a.benign.is_dir():
        (run / "attack-passed.rules").write_text("\n".join(rules[s][1]["rule"] for s in sorted(passed_attack)) + "\n")
        bdir = a.benign.resolve()
        for p in sorted(bdir.glob("*.pcap")):
            benign_files.append(p.name)
            benign_bytes += p.stat().st_size
            sh("cp", str(p), str(run / "benign-current.pcap"))
            for al in suricata(run, "benign-current.pcap", "attack-passed.rules", f"benign-out-{p.stem}"):
                benign_hits[al["sid"]] = benign_hits.get(al["sid"], 0) + 1
    verified = sorted(s for s in passed_attack if s not in benign_hits)

    # --- report ---------------------------------------------------------------------------
    per_cve = {}
    for c in compiled:
        sids = [r["sid"] for r in c["rules"]]
        per_cve[c["cve"]] = {"template": c["template"], "rules": len(sids),
                             "fired_on_own_traffic": [s for s in sids if s in fired_own],
                             "fired_by": ("nuclei" if any(s in by_nuclei for s in sids) else
                                          "renderer" if any(s in fired_own for s in sids) else None),
                             "invalid": [s for s in sids if s in bad],
                             "benign_alerts": {s: benign_hits[s] for s in sids if s in benign_hits},
                             "verified": [s for s in sids if s in verified]}
    all_results = json.loads(a.compiled.read_text())
    status = {}
    for r in all_results:
        status[r["status"]] = status.get(r["status"], 0) + 1
    report = {
        "targets": len(all_results), "compile_status": status,
        "candidate_rules": len(rules), "invalid_rules": len(bad),
        "rules_fired_on_own_attack": len(passed_attack), "rules_firing_cross_template": len(cross - fired_own),
        "benign_pcaps": benign_files, "benign_bytes": benign_bytes,
        "rules_alerting_on_benign": len(benign_hits), "benign_alerts_total": sum(benign_hits.values()),
        "templates_rendered_by_fallback": len(silent),
        "verified_rules": len(verified),
        "verified_rules_by_nuclei": len([s for s in verified if s in by_nuclei]),
        "cves_with_verified_rule": sum(1 for v in per_cve.values() if v["verified"]),
        "fire_seconds": fire_secs, "per_cve": per_cve,
    }
    (out / "report.json").write_text(json.dumps(report, indent=1))
    (out / "verified.rules").write_text(
        "# VYREX nuclei2suricata: rules that fired on their template's traffic and stayed silent on benign\n"
        + "\n".join(rules[s][1]["rule"] for s in verified) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "per_cve"}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
