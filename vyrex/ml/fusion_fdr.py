"""Are fusion's corroborated clusters more than chance? Permutation null + BH-FDR (survey Eq. 10-11).

The Group-29 survey defines an alpha-validated incident: under H0 its alerts are unrelated and
co-occur by chance, and its p-value under an explicit null, corrected for the number of
incidents tested, is at most alpha. For VYREX's exact-key fusion:

  claim     a cluster where >= 2 independent sources (reliability.source_of) report the same
            observable on the same host
  T(I)      the number of independent sources at the cluster's (host, observable) key
  null      each tool's host labels are permuted among that tool's own findings, B times:
            every tool keeps its hosts and its observables, but any real link between one
            tool's report and another's is broken. The survey's other null, permuting
            timestamps within a source, cannot change an exact-key cluster (fusion ignores
            time), so it would validate everything vacuously and is not used.
  p(I)      (1 + #{b : T(I^b) >= T(I)}) / (B + 1)                                  (Eq. 10)
  FDR       Benjamini-Hochberg at alpha over all claimed clusters                  (Eq. 11)

Components come from the findings themselves: the asset, and the observable (remote ip and
port of a flow, from `evidence`; or the CVE). Clusters built from components are checked
against fusion.build_clusters, so the test is of the clusters fusion actually made.

Two runs: the live findings (read-only), and a synthetic estate with planted links and a
known answer, which shows whether the test controls false discoveries and has power.

  python fusion_fdr.py --findings-json findings.json      # rows: id, source_tool, asset_id,
                                                          # cve_id, evidence, observable_key, dedup_key
  python fusion_fdr.py --synthetic
"""
from __future__ import annotations

import argparse
import json
import random
from collections import defaultdict

import reliability


def components(f: dict) -> tuple[str, tuple] | None:
    ev = f.get("evidence") or {}
    if isinstance(ev, str):
        try:
            ev = json.loads(ev)
        except ValueError:
            ev = {}
    host = f.get("asset_id")
    if not host:
        return None
    if ev.get("remote_ip"):
        return host, ("flow", ev["remote_ip"], ev.get("remote_port"))
    if f.get("cve_id"):
        return host, ("cve", f["cve_id"])
    return None


def _sources_by_key(rows: list[tuple[str, str, tuple]]) -> dict[tuple, set]:
    """rows: (tool, host, observable) -> {(host, observable): {independent sources}}"""
    out: dict[tuple, set] = defaultdict(set)
    for tool, host, obs in rows:
        out[(host, obs)].add(reliability.source_of(tool))
    return out


def permutation_test(rows: list[tuple[str, str, tuple]], B: int = 999, seed: int = 11) -> list[dict]:
    """-> one record per claimed cluster: key, sources, T, p."""
    observed = _sources_by_key(rows)
    claims = {k: len(s) for k, s in observed.items() if len(s) >= 2}
    if not claims:
        return []
    by_tool: dict[str, list[int]] = defaultdict(list)
    for i, (tool, _, _) in enumerate(rows):
        by_tool[tool].append(i)
    rnd = random.Random(seed)
    exceed = {k: 0 for k in claims}
    null_counts = defaultdict(int)          # T -> total null clusters with >= T sources, over B
    for _ in range(B):
        hosts = [h for _, h, _ in rows]
        for idx in by_tool.values():
            perm = [hosts[i] for i in idx]
            rnd.shuffle(perm)
            for i, h in zip(idx, perm):
                hosts[i] = h
        null = _sources_by_key([(t, hosts[i], o) for i, (t, _, o) in enumerate(rows)])
        for k, T in claims.items():
            if len(null.get(k, ())) >= T:
                exceed[k] += 1
        for t in set(claims.values()):
            null_counts[t] += sum(len(v) >= t for v in null.values())
    res = [{"key": k, "sources": sorted(observed[k]), "T": T, "p": (1 + exceed[k]) / (B + 1)}
           for k, T in claims.items()]
    # Selection-aware FDR (permutation estimate, as in SAM / Storey): of the clusters with
    # >= T sources, how many would the null produce anyway? Per-key p-values tested only on
    # the keys that DID form clusters ignore that the keys were selected by forming them.
    for r in res:
        obs = sum(t >= r["T"] for t in claims.values())
        r["expected_by_chance"] = null_counts[r["T"]] / B
        r["fdr_hat"] = min(1.0, null_counts[r["T"]] / B / obs)
    return res


def benjamini_hochberg(ps: list[float], alpha: float = 0.05) -> list[bool]:
    """Eq. 11: reject H(1..r), r = max{i : p(i) <= i * alpha / m}."""
    m = len(ps)
    order = sorted(range(m), key=lambda i: ps[i])
    r = 0
    for rank, i in enumerate(order, 1):
        if ps[i] <= rank * alpha / m:
            r = rank
    keep = set(order[:r])
    return [i in keep for i in range(m)]


def run(rows, B=999, alpha=0.05, seed=11) -> list[dict]:
    """validated_bh: Eq. 10-11 literally (BH over the claimed clusters' permutation p).
    validated: the selection-aware rule VYREX uses, estimated false share <= alpha."""
    res = permutation_test(rows, B, seed)
    for r, ok in zip(res, benjamini_hochberg([r["p"] for r in res], alpha)):
        r["validated_bh"] = ok
        r["validated"] = r["fdr_hat"] <= alpha
    return sorted(res, key=lambda r: (-r["T"], r["p"]))


def from_findings(findings: list[dict]) -> tuple[list[tuple], dict]:
    """Rows for the test, plus a check that component clusters match fusion's own."""
    import fusion
    rows, ids = [], []
    for f in findings:
        c = components(f)
        if c:
            rows.append((f.get("source_tool") or "agent", c[0], c[1]))
            ids.append(f["id"])
    fused = fusion.build_clusters(findings)
    comp = defaultdict(set)
    for fid, (_, h, o) in zip(ids, rows):
        comp[(h, o)].add(fid)
    multi_fused = {tuple(r["members"]) for r in fused.values() if r["n_sources"] >= 2}
    multi_comp = {tuple(sorted(m)) for k, m in comp.items()
                  if len({reliability.source_of(rows[ids.index(i)][0]) for i in m}) >= 2}
    return rows, {"with_components": len(rows), "fusion_multi_source": len(multi_fused),
                  "component_multi_source": len(multi_comp), "agree": multi_fused == multi_comp}


def synthetic(n_hosts=200, n_peers=400, planted=30, noise_per_tool=300, seed=5):
    """An estate with a known answer. `planted` real incidents: two independent sources report
    the same (host, peer). Plus each tool's unrelated background reports, drawn uniformly, which
    can coincide by chance; any claimed cluster that is not planted is a false discovery."""
    rnd = random.Random(seed)
    hosts = [f"h{i}" for i in range(n_hosts)]
    peers = [("flow", f"198.51.{i // 250}.{i % 250}", 443) for i in range(n_peers)]
    rows, truth = [], set()
    for _ in range(planted):
        k = (rnd.choice(hosts), rnd.choice(peers))
        truth.add(k)
        rows += [("agent", k[0], k[1]), ("misp", k[0], k[1])]
    for tool in ("agent", "misp", "sigma"):
        rows += [(tool, rnd.choice(hosts), rnd.choice(peers)) for _ in range(noise_per_tool)]
    return rows, truth


def to_markdown(title: str, res: list[dict], extra: str = "", rows: int = 40) -> str:
    v, vb = sum(r["validated"] for r in res), sum(r["validated_bh"] for r in res)
    L = [f"### {title}", "", extra,
         f"Claimed clusters (>= 2 independent sources): {len(res)}. Validated, selection-aware "
         f"(estimated false share <= 5%): **{v}**. Validated by BH over the claimed clusters' "
         f"p-values (Eq. 11 as written): {vb}.", "",
         "| host | observable | sources | T | p (Eq. 10) | BH | chance clusters with >= T sources | est. false share | validated |",
         "|---|---|---|---|---|---|---|---|---|"]
    for r in res[:rows]:
        h, o = r["key"]
        L.append(f"| {h} | {':'.join(str(x) for x in o[1:])} | {', '.join(r['sources'])} | {r['T']} | "
                 f"{r['p']:.3f} | {'yes' if r['validated_bh'] else 'no'} | {r['expected_by_chance']:.2f} | "
                 f"{r['fdr_hat']:.2f} | {'yes' if r['validated'] else 'no'} |")
    return "\n".join(x for x in L if x is not None) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--findings-json")
    ap.add_argument("--synthetic", action="store_true")
    ap.add_argument("-B", type=int, default=999)
    ap.add_argument("--out")
    a = ap.parse_args()
    md = ["## Fusion clusters under a permutation null (survey Eq. 10-11)", ""]
    if a.findings_json:
        with open(a.findings_json, encoding="utf-8") as fh:
            findings = json.load(fh)
        rows, chk = from_findings(findings)
        hosts = len({h for _, h, _ in rows})
        md.append(to_markdown("Live findings", run(rows, a.B),
                              f"{len(findings)} findings, {chk['with_components']} with host + observable on "
                              f"{hosts} hosts. Component clusters match fusion's multi-source clusters: "
                              f"{chk['agree']} ({chk['fusion_multi_source']} vs {chk['component_multi_source']}).\n"))
    if a.synthetic:
        rows, truth = synthetic()
        res = run(rows, a.B)
        chance = sum(r["key"] not in truth for r in res)
        bh = [r for r in res if r["validated_bh"]]
        est = next((r["expected_by_chance"] for r in res if r["T"] == 2), 0.0)
        md.append(to_markdown("Synthetic estate (known answer)", res,
                              f"200 hosts, 400 peers, 30 planted two-source incidents, 300 unrelated reports per tool "
                              f"(agent, misp, sigma). Of {len(res)} claimed clusters, **{chance} are chance "
                              f"coincidences** (true false share {chance / max(1, len(res)):.2f}); the permutation "
                              f"null expects {est:.1f}. BH over the claimed clusters validates {len(bh)}, of which "
                              f"{sum(r['key'] not in truth for r in bh)} false: it does not control the false share, "
                              f"because those keys were selected by forming clusters.\n", rows=6))
    out = "\n".join(md)
    print(out)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(out)


if __name__ == "__main__":
    main()
