"""Re-verify already-verified D2 rules after moving their URI literals to the normalised
buffer (compile.uri_buffer, FR-DET-03), without firing Nuclei again.

    python3 tools/nuclei2suricata/renormalize.py --rules eval/results/d2-20261202/verified.rules \
        --run <the D2 run dir: attack.pcap, targets.txt, render-targets.txt> \
        --benign <dir of benign .pcap> --out eval/results/d2-<stamp>

Both D2 tests are repeated on the rewritten rules: each must still alert on its own template's
recorded traffic (attack.pcap, attributed by destination port) and raise no alert on any benign
capture. A rule that fails either keeps its previous, raw form (it was verified as that), and
the report says which.

With --tolerant the rules are loosened by tolerant.py (form, JSON, XML and multipart bodies, header
names, Windows and Java paths) instead, under the same two tests and with the same fallback.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import shutil
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness  # noqa: E402
from compile import escape, uri_fragments  # noqa: E402
from variants import unescape  # noqa: E402

_URI = re.compile(r'http\.uri\.raw; content:"((?:[^"\\]|\\.)*)"')


def renormalise(rule: str) -> str:
    def sub(m: re.Match) -> str:
        frags = uri_fragments(unescape(m.group(1)).decode("latin-1"))
        return "; ".join(f'{buf}; content:"{escape(lit)}"' for buf, lit in frags)
    new = _URI.sub(sub, rule)
    return re.sub(r"\brev:(\d+);", lambda m: f"rev:{int(m.group(1)) + 1};", new) if new != rule else rule


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", type=pathlib.Path, required=True)
    ap.add_argument("--run", type=pathlib.Path, required=True)
    ap.add_argument("--benign", type=pathlib.Path, required=True)
    ap.add_argument("--out", type=pathlib.Path, required=True)
    ap.add_argument("--work", type=pathlib.Path, required=True)
    ap.add_argument("--tolerant", action="store_true")
    a = ap.parse_args()
    work, out = a.work.resolve(), a.out.resolve()
    work.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    old = [r for r in a.rules.read_text().splitlines() if r.startswith("alert ")]
    sid = lambda r: int(re.search(r"\bsid:(\d+);", r).group(1))
    cve = lambda r: "CVE-" + re.search(r"reference:cve,([\d-]+);", r).group(1)
    if a.tolerant:
        from tolerant import tolerant as rewrite
    else:
        rewrite = renormalise
    new = {sid(r): rewrite(r) for r in old}
    changed = {sid(r) for r in old if new[sid(r)] != r}
    ports: dict[str, set[int]] = {}
    for f in ("targets.txt", "render-targets.txt"):
        p = a.run / f
        if p.exists():
            for line in p.read_text().splitlines():
                port, c = line.split()
                ports.setdefault(c, set()).add(int(port))

    shutil.copy(a.run / "attack.pcap", work / "attack.pcap")
    (work / "new.rules").write_text("\n".join(new[s] for s in sorted(changed)) + "\n")
    attack = harness.suricata(work, "attack.pcap", "new.rules", "attack-out")
    by_sid = {sid(r): cve(r) for r in old}
    fired = {al["sid"] for al in attack if al["sid"] in changed and al["dest_port"] in ports.get(by_sid[al["sid"]], ())}
    invalid = harness.invalid_sids(work, "attack-out", changed)

    passed = fired - invalid
    (work / "passed.rules").write_text("\n".join(new[s] for s in sorted(passed)) + "\n")
    benign_hits: dict[int, int] = {}
    nbytes = 0
    for p in sorted(a.benign.resolve().glob("*.pcap")):
        nbytes += p.stat().st_size
        shutil.copy(p, work / "benign-current.pcap")
        for al in harness.suricata(work, "benign-current.pcap", "passed.rules", f"benign-{p.stem}"):
            benign_hits[al["sid"]] = benign_hits.get(al["sid"], 0) + 1
    ok = passed - set(benign_hits)
    final = [new[s] if s in ok else r for s, r in ((sid(r), r) for r in old)]
    report = {"rules": len(old), ("loosened" if a.tolerant else "uri_literals_moved"): len(changed),
              "still_fire_on_own_traffic": len(fired), "invalid": len(invalid),
              "benign_bytes": nbytes, "alerted_on_benign": {str(k): v for k, v in benign_hits.items()},
              ("now_tolerant" if a.tolerant else "now_normalised"): len(ok), "kept_as_before_after_failing": sorted(changed - ok),
              "unchanged_by_design": len(old) - len(changed)}
    (out / "report.json").write_text(json.dumps(report, indent=1))
    (out / "verified.rules").write_text(
        f"# VYREX nuclei2suricata: verified rules, {'loosened (tolerant.py)' if a.tolerant else 'URI literals matched in the normalised buffer'}\n"
        "# where they still fire on their template's traffic and stay silent on benign (FR-DET-03)\n"
        + "\n".join(final) + "\n")
    print(json.dumps(report, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
