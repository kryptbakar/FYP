#!/usr/bin/env python3
"""Make the benign command sets of measurement 2 in the runner's format.

    python3 select_benign.py NL2BASH/all.cm OUT.json [PER_SPLIT]
    python3 select_benign.py NL2BASH/all.cm OUT.json fresh     # the 800 after those (v2/CONFIRMATION.md)
    python3 select_benign.py NL2BASH/all.cm OUT.json fresh-2   # and the 800 after those (v2/CONFIRMATION-2.md)
    python3 select_benign.py NL2BASH/all.cm OUT.json fresh-3   # and the 1,600 after those (v2/CONFIRMATION-3.md)

Ordinary commands come from two places: v2/benign_admin.yaml, and NL2Bash (Lin et al., LREC
2018), real one-liners that people posted as answers. NL2Bash is GPL-3.0, so its text is not
copied into this repository: only its SHA-256 and this recipe are (v2/benign.sha256). The split
is by hash of the command, and the sample is the first PER_SPLIT of each half in hash order.

Left out, mechanically: what would take the machine away (select_tests.DESTRUCTIVE, and the
patterns below) and what waits for a keyboard or never ends.
"""
import hashlib
import json
import pathlib
import re
import sys

import yaml

from select_tests import DESTRUCTIVE

HERE = pathlib.Path(__file__).parent
UNSAFE = re.compile(r"\b(kill|killall|pkill|skill|fuser|userdel|fdisk|parted|dd|swapoff|umount|ifdown|iptables)\b"
                    r"|\brm\b.*\s(/|~|\$HOME|/\w+)/?\s*$|\b(chmod|chown|chgrp)\b.*\s-\w*R|-R\s.*\s/\S*\s*$"
                    r"|-delete|find\s+/\s.*(-exec|xargs)|\bmv\s+/\w+\s|>\s*/(etc|dev/[sv]d)")
WAITS = re.compile(r"\b(vim?|nano|emacs|less|more|man|top|htop|watch|screen|tmux|yes|read|passwd|su|visudo|ftp|telnet|crontab\s+-e)\b"
                   r"|tail\s+.*-\w*[fF]|\bsleep\b|ping(?!.*-c)|while\s+(true|:|\[\s*1)|ssh\s|nc\s+-l|^\s*(cat|bash|sh|python\d?)\s*$")


def digest(c: str) -> str:
    return hashlib.sha256(("vyrex-benign|" + c).encode()).hexdigest()


# Found the hard way: an unset variable turns `find $dir/* -exec rm` into `find /* -exec rm`.
EMPTY_VARIABLE = re.compile(r"\$\{?\w+\}?/.*(-exec|xargs|\brm\b|\bmv\b)")


def fresh(corpus: pathlib.Path, out: pathlib.Path, name: str, skip: int = 400) -> None:
    """The next commands of each half in hash order: none of them was in an earlier set."""
    first, last = {"benign-fresh": (0, 400), "benign-fresh-2": (400, 800), "benign-fresh-3": (800, 1600)}[name]
    cmds = sorted({c.strip() for c in corpus.read_text(errors="replace").splitlines() if c.strip()}, key=digest)
    ok = [c for c in cmds if not (DESTRUCTIVE.search(c) or UNSAFE.search(c) or WAITS.search(c))]
    tests = []
    for odd in (1, 0):
        part = [c for c in [c for c in ok if int(digest(c), 16) % 2 == odd][skip:] if not EMPTY_VARIABLE.search(c)]
        tests += [{"id": digest(c)[:16], "source": "nl2bash", "split": name, "kind": "benign", "technique": "nl2bash",
                   "name": "nl2bash", "executor": "bash", "command": c, "cleanup": "", "inputs": {}, "deps": [],
                   "dep_executor": "bash"} for c in part[first:last]]
    out.write_text(json.dumps(tests))
    (HERE / f"v2/{name}.sha256").write_text(f"{hashlib.sha256(out.read_bytes()).hexdigest()}  {name}.json\n")
    print(len(tests), "commands")


def main() -> None:
    if sys.argv[3:] in (["fresh"], ["fresh-2"], ["fresh-3"]):
        return fresh(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), "benign-" + sys.argv[3])
    corpus, out, n = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), int(sys.argv[3]) if len(sys.argv) > 3 else 400
    cmds = sorted({c.strip() for c in corpus.read_text(errors="replace").splitlines() if c.strip()}, key=digest)
    ok = [c for c in cmds if not (DESTRUCTIVE.search(c) or UNSAFE.search(c) or WAITS.search(c))]
    tests = []

    def add(split, source, c):
        tests.append({"id": digest(c)[:16], "source": source, "split": split, "kind": "benign", "technique": source,
                      "name": source, "executor": "bash", "command": c, "cleanup": "", "inputs": {}, "deps": [],
                      "dep_executor": "bash"})
    admin = yaml.safe_load((HERE / "v2/benign_admin.yaml").read_text())
    for part, split in (("dev", "benign-dev"), ("holdout", "benign-holdout")):
        for c in admin[part]:
            add(split, "admin", c)
        half = [c for c in ok if int(digest(c), 16) % 2 == (1 if part == "dev" else 0)]
        for c in half[:n]:
            add(split, "nl2bash", c)
    out.write_text(json.dumps(tests))
    (HERE / "v2/benign.sha256").write_text(
        f"{hashlib.sha256(corpus.read_bytes()).hexdigest()}  nl2bash all.cm\n"
        f"{hashlib.sha256(out.read_bytes()).hexdigest()}  benign.json ({n} NL2Bash commands per half)\n")
    print(len(cmds), "distinct commands,", len(ok), "usable;", {s: sum(t["split"] == s for t in tests) for s in ("benign-dev", "benign-holdout")})


if __name__ == "__main__":
    main()
