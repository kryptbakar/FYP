# AI-drafted labels for the 63-case corpus: read before opening the CSV

> **Superseded corpus (2026-11-29).** These labels are for `cases-20260829T102410Z.csv`, which
> no longer resolves to the database and was replaced by `cases-20261129T142532Z.csv`
> (PRE-LABELLING-DECISIONS.md). They do not apply to the new corpus; the research notes on
> KEV, fix versions and the IOC addresses are what led to its defects being fixed.

`ai-draft-labels-20260829T102410Z.csv` holds one label per case for
`cases/cases-20260829T102410Z.csv`, made under `rubric-v1`
([LABELLING-RUBRIC.md](../../docs/LABELLING-RUBRIC.md)), following the §3 decision order.
`../ai_draft_labels.py` regenerates it; every decision and its source is in that one file.

## What these labels are, and what they are not

- **Labeller:** Claude Opus 5.5, an AI model, drafted on 2026-11-28 at the project owner's
  request. Every row says so in the `labeller` column. **These are not human labels**, and
  the thesis must not report them as human labels.
- **Blinding held for system output.** The labels were made from the frozen case CSV only. No
  `investigations`, `triage_reports`, `investigation_evidence` or `agent_runs` row was opened.
  The only system output seen was the aggregate disposition counts printed in
  EVALUATION-PROTOCOL.md §4b (no per-case verdicts).
- **Not blind to the corpus design.** The labeller had read eval/README.md, so it knew which
  cases were constructed and that some corroboration was engineered. The constructed cases
  say "WITHHELD" in their own descriptions, so a human labeller learns that too.
- **Research was used.** Where a label depends on a public fact, the fact was checked and is
  cited in `research_notes`: the CISA KEV catalogue (v2026.11.27), FIRST EPSS (2026-11-27),
  the Debian security tracker and Ubuntu USN-5844-1 (fix versions), and Tor Onionoo (relay
  addresses). Where research contradicts a case field, the label follows the research and
  `flags` records the conflict.

## How to use them without breaking the protocol

EVALUATION-PROTOCOL.md §2 forbids "scoring a model against another model's output". The
system under test is itself an LLM, so **do not use this file as the ground truth for
macro-F1.** Use it for one of these:

1. **Third rater, recommended.** The two student labellers fill `labels-20260829T102410Z.csv`
   **without opening this file**, then compare:
   `python eval/score_labels.py --labels labels-<you>.csv --adjudicator ai-draft-labels-20260829T102410Z.csv`
   prints Cohen's κ between human and AI. Agreement is then evidence the rubric is
   reproducible. Disagreements show where humans read the rubric differently from a
   mechanical reading.
2. **Adjudication aid.** After the blind human labels are committed, the advisor reads the
   `rationale`, `flags` and `research_notes` columns when resolving disagreements.
3. **Rubric pre-test.** The `rubric_tension` flags (5 cases) are the places where a literal
   reading of §4 conflicts with normal SOC practice. Decide them **before** human labelling
   starts. Changing the rubric after seeing labels would need `rubric-v2` (§13).

If the team instead decides to use AI-assisted labels as ground truth, the thesis has to say
exactly that and name it as a threat to validity. Do not overwrite the empty human file with
these rows.

Labels are append-only (rubric §12). After this file is committed, correct a label by adding
a superseding row with a reason. Do not regenerate or edit it in place.

## Result

| Disposition | n | | Severity | n |
|---|---|---|---|---|
| ESCALATE | 15 | | CRITICAL | 9 |
| MONITOR | 35 | | HIGH | 23 |
| DISMISS | 7 | | MEDIUM | 18 |
| INSUFFICIENT_EVIDENCE | 6 | | LOW | 13 |

Confidence: 14 certain, 37 probable, 12 uncertain. The labelled severity matches the tool's
severity on 36 of 63 cases.

## What the research found wrong with the corpus itself

These matter beyond labelling: they are inputs every system under test is scored on.

1. **The KEV field is wrong on 4 cases.** CVE-2024-3094 (xz, case 11) and CVE-2024-21626
   (runc, case 16) are marked KEV but are **not** in the catalogue. CVE-2022-22965
   (Spring4Shell, case 28) and CVE-2023-34362 (MOVEit, case 29) are marked not-KEV but
   **are** in it (MOVEit with known ransomware use). The bundled feed mirror is a fixture,
   not the real catalogue. Systems A, B and C all read this field, so all three are fed
   wrong facts on these cases.
2. **5 scanner false positives where the installed version already contains the fix**
   (cases 1, 12, 23, 24, 25): openssl `3.0.2-0ubuntu1.15` (fixed in `ubuntu1.8`), glibc
   `2.36-9+deb12u3` (the fixing build), zlib1g/MiniZip (code not shipped in that binary),
   e2fsprogs `1.47.0-2` (fixed), libssl3 `3.0.9-1` (the fixing release). VYREX has no vendor
   fix-version data, so no system under test can get these right from its evidence. Report
   that as a scope limit, not as a model error.
3. **Nuclei targets don't match the asset.** Six nuclei findings name `app-gw-02`,
   `web-prod-03`, `mail-gw-01` or `vpn-edge-01` in the matched URL, but all are attached
   to `scan-target-01`. Case 33 (default credentials on a "vpn-edge" admin console) would
   flip to ESCALATE if the named host is the real target.
4. **Two pairs of duplicate rows**: 4289 duplicates 3371, and 4300 duplicates 3373. These
   are pre- and post-clustering-fix copies of the same detections. Under rubric §6 they are
   DISMISS, which no system will predict. Either keep them as a deliberate duplicate test or
   drop them from the corpus before freezing labels.
5. **The synthetic IOCs use real servers' addresses.** `185.220.101.45` ("Cobalt Strike
   C2") and `185.220.101.7` are live public Tor relays today. Future fixtures should use the
   RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), so
   no real operator's address is labelled as C2.
6. **`scan-target-01` mixes Debian releases.** It has zlib1g `1.2.11` (bullseye) *and*
   `1.2.13` (bookworm), and two kernel lines. No single real host looks like this. It is
   fine as a test fixture, but worth one sentence in the corpus description.
7. **(Checked 2026-11-29: 0 of 63 cases now resolve; see PRE-LABELLING-DECISIONS.md §0.
   The scorer no longer joins by raw id: eval/case_keys.py.)** **Case ids are live-database finding ids.** The current demo database was reseeded and no
   longer contains these ids, so `score_labels.py` and `compare_systems.py` cannot join these
   labels to verdicts until the corpus is restored, or given stable keys (plan item C1).
