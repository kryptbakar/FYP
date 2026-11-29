# Before human labelling starts: what the team has to decide

Prepared 2026-11-29. Everything here has to be settled **before** the first human label is
made. After that, rubric §13 (change control) and §12 (append-only labels) make each of
these expensive.

## Decided and done, 2026-11-29

Decided by the project owner the same day:
- **§0: option A.** The corpus was rebuilt and re-frozen as
  **`cases-20261129T142532Z.csv`** (67 cases, all §10 targets met, `case_key` on every case,
  67 of 67 resolve to the database). The recipe is in `eval/README.md`. A pre-rebuild
  snapshot of the databases is in `VYREX-WORKING-BACKUP/db-snapshots/`.
- **§1 defects:**
  1. KEV is now the real catalogue.
  2. The already-fixed scanner findings are kept; §3 decides how to label them.
  3. Nuclei results are filed against the host they name, and those hosts have asset context.
  4. No duplicates: the rebuild produced none.
  5. Every address is RFC 5737.
  6. The mixed releases are noted in the corpus description.
  The rebuild also found and fixed a new defect: "not installed" findings on hosts that had
  sent no package list at all.
- **§2: the recommendations**, as **`rubric-v2`** (change log in rubric §13).
- **§3 (adopted as part of `rubric-v2`, flagged here for review):** public reference facts may
  be looked up and cited, never system output or other raters' labels. If the team wants
  the strict rule instead, change rubric §1 **before** labelling starts.

What is left is labelling: §4 below, with
`eval/labelling/labelling-tool-20261129T142532Z.html`. The AI draft labels
(`ai-draft-labels-20260829T102410Z.csv`) belong to the superseded corpus and do not apply
to this one.

---

The rest of this document is the analysis as prepared, kept for the record.

## 0. Blocker: the frozen corpus can no longer be scored

`cases-20260829T102410Z.csv` keys each case by its `findings.id`. The demo database was
reseeded after that export, and Postgres gave the same ids to **different** findings.
Checked against the database on 2026-11-29: **0 of the 63 cases resolve.**
- **24 ids exist but now belong to another finding.** Case 1 is "CVE-2023-0286 in openssl";
  finding 1 today is the xz backdoor.
- **39 ids no longer exist.**

Until now `score_labels.py` and `compare_systems.py` would have joined labels to verdicts by
those ids, silently. They now join only on cases that provably are the same finding
(`eval/case_keys.py`), and print the rest as unresolved.

So, if this corpus were labelled now, **none of those labels could be scored.** Pick one:

| Option | What it takes | Note |
|---|---|---|
| **A. Re-freeze from today's database** (recommended) | Rebuild the corpus (below), then `eval/export_cases.py`. New exports carry `case_key` (the finding's fingerprint, stable across reseeds) | Fix the defects in §1 in the same pass, so they never reach a frozen corpus |
| B. Restore the database the corpus came from | The Postgres volume from the original Windows machine | Keeps the old corpus and its defects; ids stay fragile |

Today's database against the stratification targets (`corpus_audit.py`):
- **Met:** severity spread, tools, domains, KEV / non-KEV.
- **Gaps:**
  - total findings: 42, needs 60;
  - corroborated cases: 0, needs 6;
  - IOC matches: 0, needs 5;
  - deliberate missing-evidence cases: 0, needs 6.

The expansion scripts in `eval/README.md` close these gaps (`seed_missing_evidence.py`,
`seed_asset_context.py`, and the intel and fusion fixtures). They **write to the demo
database**, which is why this is a team decision.

The labelling tool refuses a corpus without `case_key` (override: `--allow-unkeyed`).

## 1. Corpus defects to fix while rebuilding

Found while drafting the AI labels (`AI-DRAFT-README.md`).

| # | Defect | Recommended fix |
|---|---|---|
| 1 | **KEV field wrong on 4 cases.** xz and runc are marked KEV but are not in the catalogue; Spring4Shell and MOVEit are marked not-KEV but are. The bundled KEV mirror is a 10-row fixture | Mirror the real catalogue: `docker compose --profile feeds run --rm feed-sync --feeds kev` (the one allowed online job). Then re-run scan-ingest and the risk score |
| 2 | **5 scanner findings are already fixed in the installed version** (openssl `ubuntu1.15`, glibc `deb12u3`, …) | Keep them; they are realistic. Decide the outside-research rule in §3: it decides whether these are DISMISS or MONITOR |
| 3 | **6 nuclei findings name another host in the URL** (`vpn-edge-01`, `web-prod-03`, …) but are attached to `scan-target-01` | Attach each to the host it names, or keep them as deliberate contradictory-target cases (§7 → INSUFFICIENT_EVIDENCE). Say which in the corpus description |
| 4 | **2 duplicate pairs** (4289/3371, 4300/3373) | Keep one pair as a deliberate duplicate test (DISMISS, cite the twin) and drop the other, or drop both |
| 5 | **The "C2" IOCs are real public Tor relays** (`185.220.101.45`, `185.220.101.7`) | Use the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), so no real operator is labelled as C2 in a thesis |
| 6 | `scan-target-01` mixes Debian releases | One sentence in the corpus description |

## 2. The five rubric tensions

These are places where reading the rubric literally conflicts with normal SOC practice. If
the team amends the rubric, bump `rubric_version` **now**. Labellers then use the amended
version from the start, and there is nothing to re-label. Generate the tool with
`--rubric-version`.

| Case(s) | Literal reading | Tension | Options |
|---|---|---|---|
| 17: HTTP/2 Rapid Reset (KEV), staging, internet-exposed | §4 "KEV on a reachable asset" → **ESCALATE** | It is a denial of service on a staging host; many analysts would say MONITOR | **(a) keep literal** (recommended): KEV is the strongest external signal the rubric pre-registers, and severity (MEDIUM) already records the low impact. (b) Add a carve-out: "availability-only impact on non-production → MONITOR" |
| 31: exposed `.git/config`, internet-facing | No §4 criterion → **MONITOR** | Most SOCs fix exposed source and secrets the same day | **(a) add a §4 bullet** (recommended, also settles case 33): "a scanner *demonstrated* (not inferred) unauthenticated access to secrets, source, or an admin interface on an internet-exposed asset". (b) keep literal |
| 33: default credentials on an admin console | No §4 criterion → **MONITOR** | Almost any SOC escalates a demonstrated takeover path on the internet. The URL also names `vpn-edge-01` (defect 3) | Same §4 bullet as case 31. Settle defect 3 first: if the target is contradictory, §7 applies before §4 |
| 4291 + 5213: Sigma reverse-shell-port flow plus a MISP IOC titled "low-confidence attribution", lab host, not exposed | §4 corroboration bullet (n_tools ≥ 2, one a detection) → **ESCALATE** | §9 ranks corroboration 5th, as evidence that a finding is *true*, not *urgent*. Here the corroboration was also engineered (eval/README) | **(a) clarify the bullet** (recommended): the corroborating sources must be independent, and at least one must assert malicious activity at better than low confidence. (b) keep literal |

## 3. One rule the rubric leaves open: may labellers research?

The rubric says to label "from the frozen CSV". It does not say whether a labeller may look
up a public fact, such as whether a CVE is really in KEV, or which Debian version fixed it.

- **Allow version-specific public advisories** (recommended): KEV, the Debian security
  tracker, Ubuntu USNs, vendor advisories. Cite them in the rationale. A real analyst does
  this, and it is how the 5 already-fixed findings (defect 2) get labelled correctly.
- **Forbid all outside research:** stricter. Labels then measure only what the case
  evidence shows.

Either is defensible. What is not defensible is two labellers doing different things, so
write the choice into the instructions before starting. Never allowed, under either rule:
VYREX investigation output, triage reports, or another rater's labels, AI ones included
(rubric §1, §12).

## 4. Then: labelling, in about an hour per person

1. Re-freeze: `python eval/export_cases.py` (new stamp, with `case_key`).
2. Build the tool: `python eval/make_labelling_tool.py --rubric-version <decided>`. This
   writes `eval/labelling/labelling-tool-<stamp>.html`, one offline file that works on an
   air-gapped laptop. It embeds the case data and the rubric (§3–§9). It contains no labels
   and no system output.
3. The labeller (the protocol assumes one, EVALUATION-PROTOCOL.md §2; a second student
   adds a real inter-rater κ) opens it, enters initials, and chooses **Primary**. Cases come in
   an order shuffled per person. The tool enforces the label rules:
   - a rationale is required;
   - deciding signals come from §9, in the order they drove the decision;
   - INSUFFICIENT_EVIDENCE needs evidence gaps;
   - a duplicate must name its twin.
   **Export** downloads `labels-<stamp>-<initials>.csv`; commit it. Committed labels are
   append-only (§12).
4. The advisor chooses **Advisor** and labels the fixed 20% subsample (§11). The seed and
   the case ids are printed on the tool's start page.
5. Score:
   ```bash
   python eval/score_labels.py --labels eval/labels/labels-<stamp>-AB.csv \
                               --adjudicator eval/labels/labels-<stamp>-CD.csv   # human κ
   python eval/score_labels.py --labels eval/labels/labels-<stamp>-AB.csv \
                               --adjudicator eval/labels/advisor-<stamp>-XY.csv  # advisor κ
   ```
   To use the AI draft as a third rater, it has to be re-drafted on the new corpus, **after**
   the humans have committed. It must never be shown to them first.
