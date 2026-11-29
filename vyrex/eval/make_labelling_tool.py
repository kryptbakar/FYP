"""Build the offline, BLIND labelling tool for the human labellers (rubric §1, §2, §11, §12).

    python eval/make_labelling_tool.py                     # newest frozen corpus
    python eval/make_labelling_tool.py --cases eval/cases/cases-<stamp>.csv --rubric-version rubric-v1

Writes eval/labelling/labelling-tool-<stamp>.html: one self-contained file (no network, no
external scripts or fonts, so it works on an air-gapped laptop and from file://). A labeller
opens it, enters their initials, labels every case, and presses Export. The download is in
the exact label-file format that score_labels.py reads:
    case_id,disposition,severity,rationale,deciding_signals,evidence_gaps,confidence,rubric_version,labelled_at

What it embeds, and what it must never embed:
* the frozen case CSV (exactly what a labeller may see, rubric §1) and the rubric text;
* NOT any label (ai-draft or human), NOT any investigation / triage / agent output. The
  generator reads no other file, and refuses a case CSV with a column that looks like a
  verdict (blinding is the whole point; see EVALUATION-PROTOCOL.md §2).

Modes:
* primary labeller: all cases, in an order shuffled per labeller (seeded by the initials,
  so a reload keeps it) to keep order effects out of the inter-rater comparison;
* advisor (§11): a fixed random 20% subsample, drawn here with a seed printed in the
  file and in the README, so anyone can re-derive which cases it was.
"""
from __future__ import annotations

import argparse
import csv
import html
import json
import pathlib
import random
import re

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
SUBSAMPLE_SEED = 20261129
# Label-file columns, and names of system-output fields (triage_reports / investigations).
# Asset context such as asset_criticality_rationale is case data and is allowed.
FORBIDDEN = re.compile(r"^(disposition|rationale|deciding_signals|evidence_gaps|confidence|labell?ed_at|"
                       r"labell?er|rule_fired|flags|research_notes)$|verdict|recommended_|triage|"
                       r"investigation|agent_run", re.I)
RUBRIC_SECTIONS = (1, 3, 4, 5, 6, 7, 8, 9)   # §1 what a case is (+ research rule), §3 procedure .. §9 precedence


def current_rubric_version() -> str:
    text = (ROOT / "docs" / "LABELLING-RUBRIC.md").read_text(encoding="utf-8")
    return re.search(r"Rubric version: `(rubric-v\d+)`", text).group(1)


def newest_cases() -> pathlib.Path:
    return sorted((HERE / "cases").glob("cases-*.csv"))[-1]


def md_to_html(md: str) -> str:
    """Just enough Markdown for the rubric: headings, lists, tables, bold, code, links."""
    def inline(t: str) -> str:
        t = html.escape(t)
        t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
        t = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", t)
        t = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", t)
        return re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", t)

    out, lines, i = [], md.splitlines(), 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("## "):
            out.append(f"<h3>{inline(ln[3:])}</h3>")
        elif ln.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                if not re.fullmatch(r"\|[\s:|-]+\|", lines[i].strip()):
                    rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            head, body = rows[0], rows[1:]
            out.append("<table><tr>" + "".join(f"<th>{inline(c)}</th>" for c in head) + "</tr>"
                       + "".join("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>" for r in body)
                       + "</table>")
            continue
        elif re.match(r"^(\s*)([-*]|\d+\.) ", ln):
            tag = "ol" if re.match(r"^\s*\d+\.", ln) else "ul"
            items = []
            while i < len(lines) and re.match(r"^(\s*)([-*]|\d+\.) ", lines[i]):
                item = re.sub(r"^(\s*)([-*]|\d+\.) ", "", lines[i])
                i += 1
                while i < len(lines) and lines[i].startswith("   ") and lines[i].strip():
                    item += " " + lines[i].strip()
                    i += 1
                items.append(f"<li>{inline(item)}</li>")
            out.append(f"<{tag}>{''.join(items)}</{tag}>")
            continue
        elif ln.strip() == "---" or not ln.strip():
            pass
        else:
            para = [ln]
            while i + 1 < len(lines) and lines[i + 1].strip() and not re.match(r"^(##|\||\s*[-*] |\s*\d+\. |---)", lines[i + 1]):
                i += 1
                para.append(lines[i])
            out.append(f"<p>{inline(' '.join(para))}</p>")
        i += 1
    return "\n".join(out)


def rubric_html() -> str:
    text = (ROOT / "docs" / "LABELLING-RUBRIC.md").read_text(encoding="utf-8")
    parts = re.split(r"(?m)^(?=## \d+\. )", text)
    keep = [p for p in parts if (m := re.match(r"## (\d+)\. ", p)) and int(m.group(1)) in RUBRIC_SECTIONS]
    return md_to_html("\n".join(keep))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=pathlib.Path, default=None)
    ap.add_argument("--rubric-version", default=current_rubric_version(),
                    help="default: the version the rubric document declares")
    ap.add_argument("--out-dir", type=pathlib.Path, default=HERE / "labelling")
    ap.add_argument("--allow-unkeyed", action="store_true",
                    help="build for a corpus without case_key anyway (its labels may never be scorable)")
    args = ap.parse_args()

    path = args.cases or newest_cases()
    stamp = re.search(r"cases-(.+)\.csv$", path.name).group(1)
    with path.open(encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        leaked = [c for c in reader.fieldnames if FORBIDDEN.search(c)]
        if leaked:
            raise SystemExit(f"refusing: {path.name} has columns that look like labels or system "
                             f"output: {leaked}. Labellers must not see them (rubric §1).")
        cases = list(reader)
        if "case_key" not in reader.fieldnames and not args.allow_unkeyed:
            raise SystemExit(
                f"refusing: {path.name} has no case_key column. Its case ids are database ids, which a "
                "reseed hands to other findings, so labels made on it may never join to system verdicts "
                "(eval/case_keys.py). Re-export with eval/export_cases.py, or pass --allow-unkeyed.")
    ids = [c["case_id"] for c in cases]
    n_adv = max(1, round(len(ids) * 0.2))
    advisor = sorted(random.Random(SUBSAMPLE_SEED).sample(ids, n_adv), key=int)

    data = {"stamp": stamp, "source": path.name, "rubric_version": args.rubric_version,
            "cases": cases, "advisor_ids": advisor, "subsample_seed": SUBSAMPLE_SEED}
    page = (HERE / "labelling" / "template.html").read_text(encoding="utf-8")
    page = (page.replace("__TITLE__", f"VYREX labelling · {stamp}")
                .replace("__RUBRIC__", rubric_html())
                .replace("__DATA__", json.dumps(data, ensure_ascii=False).replace("</", "<\\/")))
    args.out_dir.mkdir(parents=True, exist_ok=True)
    out = args.out_dir / f"labelling-tool-{stamp}.html"
    out.write_text(page, encoding="utf-8")
    shown = out.relative_to(ROOT) if out.is_relative_to(ROOT) else out
    print(f"wrote {shown}: {len(cases)} cases, {args.rubric_version}, "
          f"advisor subsample ({n_adv}, seed {SUBSAMPLE_SEED}): {', '.join(advisor)}")


if __name__ == "__main__":
    main()
