"""Size of real weekly updates, from real EPSS files. python tools/optical/pack/measure.py <epss folder> [out.json]

Only EPSS and Exploit-DB exist locally as dated files, so KEV and NVD are not in these numbers.
"""
from __future__ import annotations

import csv
import gzip
import json
import sys
import tempfile
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from optical.codec import DEFAULT_SYMBOL  # noqa: E402
from optical.pack import pack as P  # noqa: E402


def load(path: Path) -> list[dict]:
    day = path.name[12:22]
    with gzip.open(path, "rt") as f:
        lines = (ln for ln in f if not ln.startswith("#"))
        return [{"cve_id": r["cve"], "epss": float(r["epss"]), "percentile": float(r["percentile"]), "score_date": day}
                for r in csv.DictReader(lines)]


def main() -> None:
    files = {date.fromisoformat(p.name[12:22]): p for p in sorted(Path(sys.argv[1]).glob("epss_scores-*.csv.gz"))}
    pairs = [(a, b) for a in files for b in files if (b - a).days == 7 and a.year >= 2025][-6:]
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        P.cache_auth.keygen(d / "k.json", d / "k.pub")
        for n, (a, b) in enumerate(pairs):
            got = []
            for day in (a, b):
                c = d / f"{n}-{day}"
                c.mkdir()
                data = load(files[day])
                (c / "epss.json").write_text(json.dumps(data))
                P.integrity.write_manifest(c, "epss", data)
                P.cache_auth.write_manifest(c, {"epss": f"{day}T00:00:00+00:00"})
                got.append(P.make(c, d / f"s{n}.json", d / "k.json", d / "u.bin") | {"all": len(data)})
                P.accept(d / f"s{n}.json")
                (c / "epss.json").unlink()
            rows.append({"from": str(a), "to": str(b), "cves": got[1]["all"], "rows_sent": got[1]["rows"]["epss"],
                         "update_bytes": got[1]["bytes"], "first_full_bytes": got[0]["bytes"],
                         "seconds_of_light_2x2_12fps_no_loss": round(got[1]["bytes"] / (DEFAULT_SYMBOL * 48), 1)})
    text = json.dumps({"data": "real EPSS files; KEV, NVD and exploit rows not included", "epss_step": P.EPSS_STEP,
                       "rank_step": P.RANK_STEP, "weeks": rows}, indent=2)
    print(text)
    if len(sys.argv) > 2:
        Path(sys.argv[2]).write_text(text + "\n")


if __name__ == "__main__":
    main()
