"""A5 on GENERATED networks: solve time, and fixes needed against CVSS order.

Usage: python eval/bench/exposure/measure.py [out.json]
The networks are random, so the ratio says how the algorithm behaves, not how many fixes a real
site would save. The real-site figure is not yet measured (lab).
"""
from __future__ import annotations

import json
import random
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "services/api"))
from app import exposure as X  # noqa: E402


def network(n: int, rng: random.Random):
    """Tiers: 5% exposed, 5% crown jewels, clients mostly talk one tier inward. ~6 CVEs a host."""
    hosts = [f"h{i}" for i in range(n)]
    edge = max(1, n // 20)
    ip = {h: f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}" for i, h in enumerate(hosts, 256)}
    assets = [{"host_id": h, "ip": ip[h], "criticality": 0.9 if i >= n - edge else 0.4, "internet_exposed": i < edge}
              for i, h in enumerate(hosts)]
    flows = [{"host_id": hosts[i], "direction": "outbound", "local_ip": ip[hosts[i]], "remote_ip": ip[hosts[j]],
              "remote_port": rng.choice([443, 5432, 22]), "local_port": None, "count": 1}
             for i in range(n) for j in {min(n - 1, i + rng.randint(1, max(2, n // 5))) for _ in range(4)} if i != j]
    findings = [{"asset_id": h, "cve_id": f"CVE-2099-{k}{i}", "package_name": f"pkg{rng.randint(0, 40)}", "kev": False,
                 "cvss_score": rng.choice([5.3, 7.5, 7.8, 8.8, 9.8]), "exploit_pred_pct": rng.random() ** 0.2,
                 "runtime_tier": "listening",
                 "evidence": {"distro": {"release": "ubuntu:22.04"}, "fixed_version": "2" if rng.random() < .95 else None,
                              "runtime": {"ports": [rng.choice([443, 5432, 22])]}}}
                for i, h in enumerate(hosts) for k in range(6)]
    return assets, flows, findings


def main() -> None:
    rows = []
    for n in (50, 200, 1000):
        times, cut, cvss = [], [], []
        for seed in range(10):
            world = network(n, random.Random(seed))
            t = time.perf_counter()
            out = X.analyse(*world)
            times.append(time.perf_counter() - t)
            if out["minimum_cut"] and not out["minimum_cut"]["mitigate"]:
                assert out["minimum_cut"]["verified"]
                cut.append(out["minimum_cut"]["count"])
                cvss.append(out["comparison"]["cvss_order_all_findings"]["fixes_until_cut"])
        rows.append({"hosts": n, "networks": 10, "with_paths_cut_by_upgrades": len(cut),
                     "median_seconds": round(statistics.median(times), 3), "max_seconds": round(max(times), 3),
                     "median_minimum_cut": statistics.median(cut) if cut else None,
                     "median_fixes_in_cvss_order": statistics.median(cvss) if cvss else None})
    text = json.dumps({"data": "generated networks, not a real site", "rows": rows}, indent=2)
    print(text)
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(text + "\n")


if __name__ == "__main__":
    main()
