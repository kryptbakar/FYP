#!/usr/bin/env python3
r"""NFR-ACC-02: is fusion right to join (or not join) two findings? A kit for people to judge.

    docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc \
        "SELECT json_agg(f) FROM findings f"' > findings.json
    pairs.py sample --findings findings.json --out DIR [--n 240]
    (open DIR/label.html, two people label separately, each saves a labels file)
    pairs.py score --dir DIR --labels A.json --labels B.json

How the sample gives honest numbers. Almost all pairs of findings are obviously different, so
drawing pairs at random would teach nothing. Two strata are sampled instead, each at random:
  joined     pairs fusion put in one cluster             -> gives precision
  candidate  pairs it left apart that share a host and at least one of CVE, package, port,
             technique or remote address                 -> gives what it missed
Recall is then estimated with each stratum's true size. Pairs that share nothing are taken as
different; that assumption is printed with the result. The page never shows which stratum a
pair came from, so the label cannot follow the system's answer.
"""
from __future__ import annotations

import argparse
import html
import json
import random
import sys
from itertools import combinations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ml"))

SHOW = ["title", "asset_id", "source_tool", "domain", "severity", "cve_id", "package_name", "package_version", "port", "proto",
        "attack", "rule_id", "description", "first_seen", "last_seen"]
LINK = ("cve_id", "package_name", "port", "attack")
ANSWERS = ("same", "different", "unsure")


def strata(findings: list[dict]) -> dict[str, list[tuple[int, int]]]:
    from fusion import build_clusters
    info = build_clusters(findings)
    key = {f["id"]: tuple(info[f["id"]]["members"]) for f in findings}
    hosts: dict[str, list[dict]] = {}
    for f in findings:
        hosts.setdefault(f.get("asset_id") or "", []).append(f)
    out = {"joined": [], "candidate": []}
    for a, b in ((a, b) for rows in hosts.values() for a, b in combinations(sorted(rows, key=lambda f: f["id"]), 2)):
        if key[a["id"]] == key[b["id"]]:
            out["joined"].append((a["id"], b["id"]))
        elif any(a.get(k) not in (None, "") and a.get(k) == b.get(k) for k in LINK):
            out["candidate"].append((a["id"], b["id"]))
    return out


def sample(findings: list[dict], n: int, seed: int) -> dict:
    st, rng = strata(findings), random.Random(seed)
    half = {"joined": min(len(st["joined"]), n // 2)}
    half["candidate"] = min(len(st["candidate"]), n - half["joined"])
    half["joined"] = min(len(st["joined"]), n - half["candidate"])
    pairs = [{"a": a, "b": b, "stratum": s} for s in st for a, b in rng.sample(st[s], half[s])]
    rng.shuffle(pairs)
    return {"seed": seed, "findings": len(findings), "population": {s: len(p) for s, p in st.items()}, "pairs": pairs}


def page(plan: dict, findings: list[dict]) -> str:
    by = {f["id"]: f for f in findings}
    def cell(v):  # noqa: E306
        return html.escape("" if v is None else str(v)[:400])
    cards = []
    for i, p in enumerate(plan["pairs"]):
        a, b = by[p["a"]], by[p["b"]]
        rows = "".join(f"<tr><th>{k}</th><td>{cell(a.get(k))}</td><td>{cell(b.get(k))}</td></tr>" for k in SHOW if a.get(k) or b.get(k))
        opts = "".join(f'<label><input type=radio name=p{i} value={o}> {o}</label> ' for o in ANSWERS)
        cards.append(f"<section><h2>Pair {i + 1} of {len(plan['pairs'])}</h2><table>{rows}</table><p>{opts}</p></section>")
    return f"""<!doctype html><meta charset=utf-8><title>Same problem?</title>
<style>body{{font:15px system-ui;max-width:1000px;margin:2em auto;padding:0 1em}}td,th{{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top;width:45%}}
th{{width:10%;font-weight:500}}table{{border-collapse:collapse;width:100%}}section{{margin:2em 0}}label{{margin-right:1em}}#bar{{position:sticky;top:0;background:#fff;padding:.6em 0;border-bottom:1px solid #ccc}}</style>
<h1>Do these two alerts describe the same problem?</h1>
<p><b>Same</b>: fixing or closing one would settle the other, because both report one underlying problem on this machine.
<b>Different</b>: each needs its own work, even if they look alike or belong to one attack. Work alone and do not discuss pairs until both of you are done.</p>
<div id=bar><input id=who placeholder="Your name or initials"> <button onclick=save()>Save labels</button> <span id=left></span></div>
{''.join(cards)}
<script>
const N={len(plan['pairs'])},K='vyrex-fusion-{plan['seed']}';let L=JSON.parse(localStorage.getItem(K)||'{{}}');
for(const k in L){{const e=document.querySelector(`input[name=p${{k}}][value=${{L[k]}}]`);if(e)e.checked=true}}
const left=()=>document.getElementById('left').textContent=(N-Object.keys(L).length)+' left';left();
document.addEventListener('change',e=>{{if(e.target.type==='radio'){{L[e.target.name.slice(1)]=e.target.value;localStorage.setItem(K,JSON.stringify(L));left()}}}});
function save(){{const w=document.getElementById('who').value.trim();if(!w){{alert('Write your name first');return}}
const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify({{seed:{plan['seed']},labeller:w,labels:L}},null,1)]));a.download='labels-'+w.replace(/\\W/g,'_')+'.json';a.click()}}
</script>"""


def estimate(pairs: list[tuple[str, bool]], size: dict[str, int]) -> tuple[float | None, float | None]:
    """(precision, recall) from (stratum, is the same problem) with the strata's true sizes."""
    def rate(s):
        xs = [same for st, same in pairs if st == s]
        return sum(xs) / len(xs) if xs else None
    joined, missed = rate("joined"), rate("candidate")
    if joined is None:
        return None, None
    tp, fn = joined * size["joined"], (missed or 0.0) * size["candidate"]
    return joined, tp / (tp + fn) if tp + fn else None


def score(plan: dict, files: list[dict], settled: dict[str, str] | None = None, boots: int = 2000) -> dict:
    if any(f["seed"] != plan["seed"] for f in files):
        raise ValueError("a labels file belongs to another sample")
    if len({f["labeller"] for f in files}) != len(files):
        raise ValueError("two labels files carry the same name")
    settled, final, open_ = settled or {}, [], []
    both = agree = 0
    counts: list[dict[str, int]] = [dict.fromkeys(ANSWERS, 0) for _ in files]
    for i, p in enumerate(plan["pairs"]):
        got = [f["labels"].get(str(i)) for f in files]
        if len(files) == 2 and all(got):
            both += 1
            agree += got[0] == got[1]
            for c, g in zip(counts, got):
                c[g] += 1
        ans = got[0] if len(set(got)) == 1 and got[0] in ("same", "different") else settled.get(str(i))
        if ans in ("same", "different"):
            final.append((p["stratum"], ans == "same"))
        else:
            open_.append(i + 1)
    kappa = None
    if both:
        pe = sum(counts[0][k] * counts[1][k] for k in ANSWERS) / both ** 2
        kappa = None if pe == 1 else round((agree / both - pe) / (1 - pe), 3)
    prec, rec = estimate(final, plan["population"])
    rng, ps, rs = random.Random(1), [], []
    by = {s: [x for x in final if x[0] == s] for s in ("joined", "candidate")}
    for _ in range(boots if final else 0):
        a, b = estimate([x for xs in by.values() if xs for x in rng.choices(xs, k=len(xs))], plan["population"])
        ps += [a] if a is not None else []
        rs += [b] if b is not None else []

    def ci(v):
        v = sorted(v)
        return [round(v[int(0.025 * len(v))], 4), round(v[int(0.975 * len(v)) - 1], 4)] if v else None
    enough = len(final) >= 200 and len(files) >= 2
    return {"labellers": len(files), "pairs_labelled": len(final), "undecided_pairs": open_, "kappa": kappa,
            "precision": None if prec is None else round(prec, 4), "precision_95": ci(ps),
            "recall": None if rec is None else round(rec, 4), "recall_95": ci(rs), "population": plan["population"],
            "nfr_acc_02": "not judged: needs 200 decided pairs from two people" if not enough or prec is None or rec is None
            else "met" if prec >= 0.95 and rec >= 0.90 else "not met",
            "assumption": "pairs on one host that share no CVE, package, port or technique, and pairs on different hosts, are taken as different"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("sample")
    a.add_argument("--findings", type=Path, required=True)
    a.add_argument("--out", type=Path, required=True)
    a.add_argument("--n", type=int, default=240)
    a.add_argument("--seed", type=int, default=20261225)
    b = sub.add_parser("score")
    b.add_argument("--dir", type=Path, required=True)
    b.add_argument("--labels", type=Path, action="append", required=True)
    b.add_argument("--settled", type=Path, help='{"pair index from 0": "same"|"different"} decided by a third person')
    o = ap.parse_args()
    if o.cmd == "sample":
        rows = json.loads(o.findings.read_text())
        rows = rows if isinstance(rows, list) else rows["findings"]
        plan = sample(rows, o.n, o.seed)
        if (o.out / "plan.json").exists():
            sys.exit(f"{o.out}/plan.json exists: a sample is drawn once, use a new folder")
        o.out.mkdir(parents=True, exist_ok=True)
        (o.out / "plan.json").write_text(json.dumps(plan))
        (o.out / "label.html").write_text(page(plan, rows))
        print(f"{len(plan['pairs'])} pairs from {plan['population']} -> {o.out}/label.html"
              + ("" if len(plan["pairs"]) >= 200 else "   FEWER THAN 200: use more findings"))
        return 0
    r = score(json.loads((o.dir / "plan.json").read_text()), [json.loads(p.read_text()) for p in o.labels],
              json.loads(o.settled.read_text()) if o.settled else None)
    (o.dir / "score.json").write_text(json.dumps(r, indent=1))
    print(json.dumps(r, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
