#!/usr/bin/env python3
"""Make the `rta` attack set of the confirmation run (v2/CONFIRMATION.md) from Elastic's
Red Team Automation scripts (github.com/elastic/cortado).

    python3 select_rta.py CORTADO_DIR OUT_DIR            # `rta`
    python3 select_rta.py CORTADO_DIR OUT_DIR helper     # `rta-helper`: the scripts left out there

Writes OUT_DIR/rta.json (runner format) and OUT_DIR/launch.py, which goes beside the package on the
victim (with `helper`: rta-helper.json and launch-helper.py). The scripts are under the Elastic License 2.0 and are not copied into this repository; only
the commit and the hash of the list are recorded (v2/rta.sha256).

Taken: every script for Linux, except those that need the bundled helper program, which exists for
x86-64 only. They form `rta-helper`, which runs with a native stand-in (v2/vm/rta_helper.c). Nobody chose among them. A script is started by number: its name would otherwise stand
on a command line, where a rule could match the name instead of the behaviour.
"""
import ast
import hashlib
import json
import pathlib
import sys

LAUNCH = '''import sys
sys.path.insert(0, "/opt/cortado")
from cortado.rtas import _REGISTRY, load_module
NAMES = %s
n = int(sys.argv[1])   # 0: start up and do nothing, for empty windows
if n:
    load_module(NAMES[n - 1])
    found = [r for r in _REGISTRY.values() if r.name == NAMES[n - 1]] or list(_REGISTRY.values())
    found[0].code_func()
'''


def facts(text: str) -> dict:
    """Arguments of the register_code_rta(...) decorator, read without running the file."""
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", "")) == "register_code_rta":
            kw = {k.arg: k.value for k in node.keywords}
            return {"name": ast.literal_eval(kw["name"]), "id": ast.literal_eval(kw["id"]),
                    "linux": "LINUX" in ast.dump(kw["platforms"]),
                    "techniques": ast.literal_eval(kw["techniques"]) if "techniques" in kw else []}
    return {"linux": False}


def main() -> None:
    src, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    kind = "rta-helper" if sys.argv[3:] == ["helper"] else "rta"
    launcher = "launch-helper.py" if kind == "rta-helper" else "launch.py"
    commit = (src / "COMMIT").read_text().strip()
    names, tests, left = [], [], 0
    for f in sorted((src / "cortado/rtas").glob("*.py")):
        if f.name.startswith("_"):
            continue
        text = f.read_text()
        d = facts(text)
        if not d["linux"]:
            continue
        if ("linux.ditto_and_spawn" in text or "linux_ditto" in text) != (kind == "rta-helper"):
            left += 1
            continue
        names.append(f.stem)
        tests.append({"id": d["id"], "source": "elastic-cortado", "split": kind, "kind": "attack",
                      "technique": (d["techniques"] or ["none"])[0], "name": f"script {len(names)}", "executor": "sh",
                      "command": f"python3 /opt/cortado/{launcher} {len(names)}", "cleanup": "", "inputs": {}, "deps": [],
                      "dep_executor": "sh"})
    (out / launcher).write_text(LAUNCH % json.dumps(names))
    (out / f"{kind}.json").write_text(json.dumps(tests))
    digest = hashlib.sha256((out / f"{kind}.json").read_bytes() + (out / launcher).read_bytes()).hexdigest()
    (pathlib.Path(__file__).parent / f"v2/{kind}.sha256").write_text(
        f"{commit}  elastic/cortado commit\n{digest}  {kind}.json + {launcher}\n")
    print(len(tests), "scripts,", left, "left out,",
          len({t["technique"] for t in tests}), "techniques,", sum(t["technique"] == "none" for t in tests), "without one")


if __name__ == "__main__":
    main()
