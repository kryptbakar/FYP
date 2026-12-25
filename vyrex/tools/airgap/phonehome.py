#!/usr/bin/env python3
"""C3: which program tries to reach out? Watch every container's own network and name it.

verify-egress.sh proves the seal holds. This asks a different question: did anything TRY?
A tool that keeps calling its vendor is a risk the day someone unseals a network, so each
attempt is listed with the service that made it and the name or address it wanted.

    python3 tools/airgap/phonehome.py --minutes 60 --out result/       (needs Docker, uses tcpdump)
    python3 tools/airgap/phonehome.py --starts --minutes 60 --out result/   (also restarts every service)
    python3 tools/airgap/phonehome.py --read result/                   (judge an earlier capture)

A sidecar joins each running container's network namespace and records two kinds of packet:
DNS questions and the first packet of outgoing TCP connections (plus QUIC). It cannot see a
program that never runs during the window, or what an encrypted request says.

Many programs call home once, when they start, and a sidecar can only join a container that is
already running. --starts restarts the project's containers while a capture on the Docker host
listens. Ollama's call to ollama.com was found this way after a quiet minute had passed.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

IMAGE = "nicolaka/netshoot:v0.13"
FILTER = "(udp dst port 53) or (tcp dst port 53) or (tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn) or (udp dst port 443)"
LINE = re.compile(r"\bIP6? (?P<src>[0-9a-fA-F:.]+)\.(?P<sport>\d+) > (?P<dst>[0-9a-fA-F:.]+)\.(?P<port>\d+): (?P<rest>.*)$")
QUESTION = re.compile(r"\b(?:A|AAAA|HTTPS|SRV|TXT|CNAME)\? (?P<name>\S+?)\.? ")
# Names with no dot, and Docker's / Kubernetes' own suffixes, never leave the site.
LOCAL_NAME = re.compile(r"^[^.]+$|\.(local|internal|svc|localhost|localdomain|lan|test|invalid|arpa)$", re.I)


def attempts(text: str, own: set[str] = frozenset()) -> Counter:
    """(kind, target) -> times, for traffic that was meant to leave the site."""
    out: Counter = Counter()
    for line in text.splitlines():
        m = LINE.search(line)
        if not m or (own and m["src"] not in own and not ipaddress.ip_address(m["src"]).is_loopback):
            continue                                     # someone else's packet arriving here
        q = QUESTION.search(m["rest"] + " ")
        if q and m["port"] == "53":
            if not LOCAL_NAME.search(q["name"]):
                out[("name", q["name"].lower())] += 1
            continue
        if ipaddress.ip_address(m["dst"]).is_global:
            out[("address", f"{m['dst']}:{m['port']}")] += 1
    return out


def docker(*a: str) -> str:
    return subprocess.run(["docker", *a], capture_output=True, text=True, check=True).stdout


def addresses(cid: str) -> list[str]:
    nets = json.loads(docker("inspect", "-f", "{{json .NetworkSettings.Networks}}", cid)) or {}
    return [n.get("IPAddress") for n in nets.values() if n.get("IPAddress")]


def capture_starts(rows: list[list[str]], out: Path, settle: int) -> None:
    sid = docker("run", "-d", "--network", "host", "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
                 IMAGE, "tcpdump", "-i", "any", "-nn", "-l", "-tttt", FILTER).strip()
    try:
        time.sleep(2)
        docker("restart", "-t", "30", *[cid for cid, _ in rows])
        time.sleep(settle)
        log = subprocess.run(["docker", "logs", sid], capture_output=True, text=True)
        (out / "starts.log").write_text(log.stdout)
        (out / "starts.json").write_text(json.dumps({"tcpdump": "listening on" in log.stderr,
                                                     "services": {svc: addresses(cid) for cid, svc in rows}}, indent=1))
    finally:
        subprocess.run(["docker", "rm", "-f", sid], capture_output=True)


def judge_starts(text: str, services: dict[str, list[str]]) -> dict[str, Counter]:
    """Who called out while starting. Docker forwards name questions itself, so a name (and the
    translated copy of a connection) may carry no container's address: those go to one extra row."""
    lines = [x for x in text.splitlines() if (m := LINE.search(x)) and not ipaddress.ip_address(m["src"]).is_loopback]
    text = "\n".join(lines)
    found = {svc: a for svc, ips in services.items() if ips and (a := attempts(text, set(ips)))}
    known = {k for a in found.values() for k in a}
    rest = Counter({k: n for k, n in attempts(text).items() if k not in known})
    return found | ({"(asked through Docker)": rest} if rest else {})


def capture(project: str, minutes: float, out: Path, starts: int = 0) -> None:
    rows = [r.split("\t") for r in docker("ps", "--filter", f"label=com.docker.compose.project={project}", "--format",
                                          '{{.ID}}\t{{.Label "com.docker.compose.service"}}').splitlines()]
    if not rows:
        sys.exit(f"no running container in project {project}: start the stack first")
    out.mkdir(parents=True, exist_ok=True)
    if starts:
        capture_starts(rows, out, starts)
    started, meta = [], {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "minutes": minutes, "services": {}}
    try:
        for cid, svc in rows:
            ips = addresses(cid)
            meta["services"][svc] = {"ips": ips, "watched": bool(ips)}
            if not ips:
                continue
            started.append((svc, docker("run", "-d", "--network", f"container:{cid}", "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
                                        IMAGE, "tcpdump", "-i", "any", "-nn", "-l", "-tttt", FILTER).strip()))
        time.sleep(minutes * 60)
    finally:                                             # only the sidecars this run started
        for svc, sid in started:
            log = subprocess.run(["docker", "logs", sid], capture_output=True, text=True)
            (out / f"{svc}.txt").write_text(log.stdout)
            meta["services"][svc]["tcpdump"] = "listening on" in log.stderr
            subprocess.run(["docker", "rm", "-f", sid], capture_output=True)
        (out / "meta.json").write_text(json.dumps(meta, indent=1))


def judge(folder: Path, allow: set[str]) -> dict:
    meta = json.loads((folder / "meta.json").read_text())
    found, blind = {}, []
    for svc, m in sorted(meta["services"].items()):
        f = folder / f"{svc}.txt"
        if not m.get("tcpdump") or not f.exists():
            blind.append(svc)                            # not watched is not the same as quiet
            continue
        a = attempts(f.read_text(), set(m["ips"]))
        if a:
            found[svc] = [{"kind": k, "target": t, "times": n} for (k, t), n in a.most_common()]
    starts = json.loads(s.read_text()) if (s := folder / "starts.json").exists() else None
    if starts:
        if not starts["tcpdump"]:
            blind.append("(starts)")
        for svc, a in judge_starts((folder / "starts.log").read_text(), starts["services"]).items():
            found.setdefault(svc, []).extend({"kind": k, "target": t, "times": n, "when": "start"} for (k, t), n in a.most_common())
    return {"starts_watched": bool(starts and starts["tcpdump"]), "minutes": meta["minutes"], "watched": len(meta["services"]) - len(blind), "not_watched": blind,
            "attempts": found, "unexpected": sorted(set(found) - allow), "passed": not (set(found) - allow) and not blind}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--minutes", type=float, default=60)
    ap.add_argument("--project", default="vyrex")
    ap.add_argument("--starts", action="store_true", help="first restart every service of the project and watch it start")
    ap.add_argument("--settle", type=int, default=60, help="seconds to watch after the restart")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--read", type=Path)
    ap.add_argument("--allow", default="feed-sync,mirror-sync", help="services meant to reach out")
    a = ap.parse_args()
    folder = a.read or a.out or ap.error("--out or --read is needed")
    if not a.read:
        capture(a.project, a.minutes, folder, a.settle if a.starts else 0)
    r = judge(folder, {s for s in a.allow.split(",") if s})
    (folder / "result.json").write_text(json.dumps(r, indent=1))
    for svc, rows in r["attempts"].items():
        for x in rows[:20]:
            print(f"  {svc:28} {x['kind']:8} {x['target']}  x{x['times']}{'  (at start)' if x.get('when') else ''}")
    if r["not_watched"]:
        print("  NOT WATCHED:", ", ".join(r["not_watched"]))
    print(f"watched={r['watched']} services_calling_out={len(r['unexpected'])} not_watched={len(r['not_watched'])} "
          f"minutes={r['minutes']} starts_watched={'yes' if r['starts_watched'] else 'no'}")
    return 0 if r["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
