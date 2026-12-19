#!/usr/bin/env python3
"""Choose the development and held-out attack tests for NFR-VAL-02, without a human choosing.

    python3 select_tests.py ART_CHECKOUT CALDERA_STOCKPILE_CHECKOUT OUT_DIR

Writes attacks.json (every eligible test, trimmed to what the runner needs) and split.yaml.

The split is by ATT&CK technique FAMILY (T1059.004 and T1059.006 go together), so no held-out
test is a variant of something a rule was developed on:
  dev       families of the 29 tests of the first plan (plan.yaml: already seen), plus the
            families whose sha256("vyrex-nfr-val-02|<family>") is odd
  holdout   every other family, from Atomic Red Team (Red Canary)
  caldera   every eligible Linux ability of MITRE Caldera's stockpile, all families: a second
            author's attacks. Reported separately; its overlap with dev families is marked.

A test is left out only by these mechanical rules (counts and reasons go to split.yaml):
  executor    not sh or bash (manual and PowerShell tests)
  destructive it would take the lab machine or its disk away (DESTRUCTIVE below)
  cloud       it needs a cloud or SaaS account (CLOUD below)
"""
import collections
import hashlib
import json
import pathlib
import re
import sys

import yaml

HERE = pathlib.Path(__file__).parent
DESTRUCTIVE = re.compile(
    r"\b(shutdown|reboot|halt|poweroff|telinit|init\s+[06])\b|systemctl\s+(reboot|poweroff|halt|suspend|hibernate)"
    r"|/proc/sysrq-trigger|\bmkfs|\bof=/dev/(sd|vd|nvme|xvd)|rm\s+-\w*\s+/(\s|$|\*)|--no-preserve-root|:\(\)\s*\{"
    r"|cryptsetup\s+luksFormat", re.I)
CLOUD = re.compile(r"\b(aws|az|gcloud|gsutil|kubectl|esxcli|o365|docker)\b\s", re.I)
CLOUD_PLATFORMS = {"azure-ad", "office-365", "google-workspace", "containers", "iaas", "saas"}


def family(t: str) -> str:
    return t.split(".")[0]


def odd(fam: str) -> bool:
    return int(hashlib.sha256(f"vyrex-nfr-val-02|{fam}".encode()).hexdigest(), 16) % 2 == 1


def reason(executor: str, text: str) -> str | None:
    if executor not in ("sh", "bash"):
        return "executor"
    if DESTRUCTIVE.search(text):
        return "destructive"
    if CLOUD.search(text):
        return "cloud"
    return None


def atomic(root: pathlib.Path):
    for f in sorted(root.glob("atomics/T*/T*.yaml")):
        d = yaml.safe_load(f.read_text())
        for t in d.get("atomic_tests", []):
            if "linux" not in t.get("supported_platforms", []):
                continue
            ex = t["executor"]
            yield {"id": t["auto_generated_guid"], "source": "atomic-red-team", "technique": d["attack_technique"],
                   "name": t["name"], "executor": ex.get("name"), "command": ex.get("command") or "",
                   "cleanup": ex.get("cleanup_command") or "", "elevated": bool(ex.get("elevation_required")),
                   "inputs": {k: str(v.get("default", "")) for k, v in (t.get("input_arguments") or {}).items()},
                   "deps": [{"check": x.get("prereq_command") or "", "get": x.get("get_prereq_command") or ""}
                            for x in t.get("dependencies") or []],
                   "dep_executor": t.get("dependency_executor_name") or ex.get("name")}


def caldera(root: pathlib.Path):
    for f in sorted(root.glob("data/abilities/*/*.yml")):
        for a in yaml.safe_load(f.read_text()) or []:
            for shell, spec in ((a.get("platforms") or {}).get("linux") or {}).items():
                for sh in str(shell).split(","):
                    yield {"id": a["id"], "source": "caldera-stockpile",
                           "technique": a["technique"]["attack_id"], "name": a["name"], "executor": sh,
                           "command": (spec or {}).get("command") or "", "cleanup": str((spec or {}).get("cleanup") or ""),
                           "elevated": a.get("privilege") == "Elevated", "inputs": {}, "deps": [],
                           "dep_executor": sh, "payloads": (spec or {}).get("payloads") or []}


def main() -> None:
    art, cal, out = map(pathlib.Path, sys.argv[1:4])
    seen29 = {family(t["technique"]) for t in yaml.safe_load((HERE / "plan.yaml").read_text())["tests"]}
    kept, left, split = [], collections.Counter(), collections.defaultdict(list)
    for t in list(atomic(art)) + list(caldera(cal)):
        why = reason(t["executor"], t["command"])
        if why is None and t["source"].startswith("caldera") and (
                not t["command"] or re.search(r"#\{", t["command"]) or t["payloads"]):
            why = "needs another ability's output or a payload"      # Caldera facts: #{host.file.path}
        if why:
            left[f"{t['source']}: {why}"] += 1
            continue
        fam = family(t["technique"])
        t["split"] = ("caldera" if t["source"].startswith("caldera")
                      else "dev" if fam in seen29 or odd(fam) else "holdout")
        kept.append(t)
        split[t["split"]].append(t)
    out.mkdir(parents=True, exist_ok=True)
    (out / "attacks.json").write_text(json.dumps(kept, indent=0, sort_keys=True))
    devfam = {family(t["technique"]) for t in split["dev"]}
    doc = {"atomic_red_team_commit": (art / ".git/HEAD").read_text().strip(),
           "attacks_sha256": hashlib.sha256((out / "attacks.json").read_bytes()).hexdigest(),
           "left_out": dict(sorted(left.items())),
           "counts": {k: {"tests": len(v), "techniques": len({t["technique"] for t in v})} for k, v in sorted(split.items())},
           "caldera_tests_in_dev_families": sum(family(t["technique"]) in devfam for t in split["caldera"]),
           **{k: [{"id": t["id"], "technique": t["technique"]} for t in v] for k, v in sorted(split.items())}}
    (out / "split.yaml").write_text("# Generated by select_tests.py. Do not edit.\n" + yaml.safe_dump(doc, sort_keys=False, width=200))
    print(yaml.safe_dump({k: doc[k] for k in ("left_out", "counts", "caldera_tests_in_dev_families")}, sort_keys=False))


if __name__ == "__main__":
    main()
