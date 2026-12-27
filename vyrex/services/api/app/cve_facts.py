"""What the stored lists say about a vulnerability, in words, and nothing the lists do not say."""
from __future__ import annotations

import json
import re
from pathlib import Path

CWE: dict[str, list[str]] = json.loads((Path(__file__).parent / "data" / "cwe.json").read_text())

_WHERE = {"N": "from anywhere on the network", "A": "from the same local network", "L": "only by somebody who already runs programs on the machine",
          "P": "only by somebody who touches the machine"}
_AMOUNT = {"C": ("read all data", "read some data"), "I": ("change all data", "change some data"), "A": ("stop the service", "slow the service down")}


def weakness(cwe: str | None) -> dict | None:
    w = CWE.get(cwe or "")
    return {"id": cwe, "name": w[0], "text": w[1]} if w else None


def vector(v: str | None) -> dict | None:
    """A CVSS vector (2, 3 or 4) as sentences."""
    m = dict(p.split(":", 1) for p in (v or "").strip("()").split("/") if ":" in p and not p.startswith("CVSS"))
    if "AV" not in m:
        return None
    needs = [f"It can be used {_WHERE.get(m['AV'], 'in an unknown way')}."]
    pr = m.get("PR") or {"N": "N", "S": "L", "M": "H"}.get(m.get("Au", ""))
    needs.append({"N": "The attacker needs no account.", "L": "The attacker needs an ordinary account.", "H": "The attacker needs an administrator's account."}.get(pr or "", ""))
    needs.append({"N": "Nobody has to click or open anything.", "R": "Somebody has to click or open something.", "P": "Somebody has to be using the software.",
                  "A": "Somebody has to click or open something."}.get(m.get("UI", ""), ""))
    if m.get("AC") == "H" or m.get("AT") == "P":
        needs.append("It works only under special conditions.")
    can = []
    for k, (full, part) in _AMOUNT.items():
        x = m.get("V" + k) or m.get(k)
        if x in ("H", "C") and k in ("C", "I", "A"):
            can.append(full)
        elif x in ("L", "P"):
            can.append(part)
    return {"needs": " ".join(n for n in needs if n), "can": can, "remote": m["AV"] == "N" and pr == "N"}


def versions(rows: list[dict]) -> list[dict]:
    """One line per product, with the version ranges the list gives for it."""
    out: dict[tuple, list[str]] = {}
    for r in rows:
        lo, hi = r["version_start"], r["version_end"]
        if lo and hi and lo == hi:
            t = lo
        elif lo and hi:
            t = f"{lo} up to {hi}" + (", which is fixed" if r["version_end_excl"] else "")
        elif hi:
            t = f"{'before' if r['version_end_excl'] else 'up to'} {hi}"
        elif lo:
            t = f"{lo} and later"
        else:
            t = "every version"
        k = (r["vendor"] or "", re.sub(r"\\(.)", r"\1", r["product"]))
        if t not in out.setdefault(k, []):
            out[k].append(t)
    return [{"vendor": v, "product": p, "versions": x[:8], "more": max(0, len(x) - 8)} for (v, p), x in out.items()]


def sentences(text: str | None, most: int = 320) -> str:
    """The start of a description, cut after a whole sentence when there is one."""
    t = " ".join((text or "").split())
    if len(t) <= most:
        return t
    cut = max(t.rfind(". ", 0, most), t.rfind("; ", 0, most))
    return t[:cut + 1] if cut > 60 else t[:t.rfind(" ", 0, most)] + " ..."


def told(d: dict, scores: bool = True) -> list[str]:
    """The page about one CVE (`/entity/cve/...`) as a few lines, only with what the lists hold."""
    meta, out = d["meta"], []
    if meta.get("description"):
        out.append(sentences(meta["description"]))
    if d["weakness"]:
        out.append(f"Kind of mistake: {d['weakness']['name']} ({d['weakness']['id']}).")
    if d["how"]:
        can = d["how"]["can"]
        out.append(d["how"]["needs"] + (f" The attacker can then {', '.join(can[:-1]) + ' and ' + can[-1] if len(can) > 1 else can[0]}." if can else ""))
    facts = []
    if meta.get("cvss_score") is not None:
        facts.append(f"CVSS {float(meta['cvss_score']):.1f}")
    if d["epss"] and d["epss"]["epss"] is not None:
        facts.append(f"EPSS {float(d['epss']['epss']) * 100:.1f}% chance of being used in the next 30 days")
    k = d["kev"]
    if k:
        facts.append("on CISA's list of holes that criminals use" + (f" since {k['date_added']}" if k["date_added"] else "")
                     + (", also for ransomware" if (k["known_ransomware"] or "").lower() == "known" else ""))
    if d["exploits"]:
        facts.append(f"{len(d['exploits'])} public exploit(s) known")
    if facts and scores:
        out.append("; ".join(facts)[:1].upper() + "; ".join(facts)[1:] + ".")
    if d["products"]:
        shown = [f"{p['product'].replace('_', ' ')} ({', '.join(p['versions'][:3])})" for p in d["products"][:3]]
        more = d["products_total"] - len(shown)
        out.append("Affected: " + "; ".join(shown) + (f"; and {more} more" if more > 0 else "") + ".")
    fixed = [f for f in d["fixes"] if f.get("fixed_version")]
    if fixed:
        out.append("Fixed in: " + "; ".join(f"{f['distro']} {f['release']} {f['package']} {f['fixed_version']}" for f in fixed[:3])
                   + (f"; and {len(fixed) - 3} more" if len(fixed) > 3 else "") + ".")
    return out
