"""Make services/api/app/data/attack.json from MITRE's own ATT&CK file, so VYREX can name every
technique without the internet.

    curl -LO https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
    python tools/attack/build_table.py enterprise-attack.json

Run it on a connected machine when a new ATT&CK version comes out. Rules and old findings keep
technique numbers that MITRE has replaced since, so the replacements are kept too.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[2] / "services/api/app/data/attack.json"
NOTICE = ("(c) The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. "
          "ATT&CK is a registered trademark of The MITRE Corporation.")


def number(o: dict) -> str | None:
    return next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)


def table(objects: list[dict]) -> dict:
    by = {o["id"]: o for o in objects if "id" in o}
    version = next(o["x_mitre_version"] for o in objects if o["type"] == "x-mitre-collection")
    matrix = next(o for o in objects if o["type"] == "x-mitre-matrix")
    tactics = [[by[r]["x_mitre_shortname"], by[r]["name"]] for r in matrix["tactic_refs"]]
    order = [t[0] for t in tactics]
    live, gone = {}, {}
    for o in objects:
        if o["type"] != "attack-pattern" or not (n := number(o)):
            continue
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            gone[o["id"]] = n
        else:
            live[n] = [o["name"], sorted({p["phase_name"] for p in o.get("kill_chain_phases", []) if p["phase_name"] in order}, key=order.index)]
    replaced = {gone[o["source_ref"]]: number(by[o["target_ref"]]) for o in objects
                if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by" and o["source_ref"] in gone and o["target_ref"] in by}
    return {"version": version, "notice": NOTICE, "tactics": tactics,
            "techniques": dict(sorted(live.items())), "replaced": dict(sorted((k, v) for k, v in replaced.items() if v and k not in live))}


if __name__ == "__main__":
    t = table(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["objects"])
    OUT.write_text(json.dumps(t, ensure_ascii=False, separators=(",", ":")).replace('],"T', '],\n"T') + "\n", encoding="utf-8")
    print(f"ATT&CK {t['version']}: {len(t['techniques'])} techniques, {len(t['tactics'])} tactics, {len(t['replaced'])} replaced numbers -> {OUT.name}")
