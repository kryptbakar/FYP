# Traceability: PRDS Agreed-to requirements → code, tests, evidence

Generated 2026-12-19 (plan item 56). It covers every requirement whose status is `A`
(Agreed-to) in the PRDS data (`reports/PRDS/data/requirements.py`, `nfrs.py`): 22 FRs and
12 NFRs. Each fit criterion is split into clauses. For each clause the table gives the
implementation, the test that checks it, the evidence with the number, and a verdict.
Paths are relative to `vyrex/` unless they start with `plans/` or `reports/` (project folder).
Every number below was read from the raw result file, the test source or the commit. Where a
number exists only in the progress log or a commit message, the table says so.

Verdicts:

| Verdict | Meaning |
|---|---|
| **MET** | Measured on the laptop and passing, with the number. For a deterministic property (a status code, a refusal), the passing test is the measurement. |
| **MET-LAPTOP-SCALE** | Measured and passing, but the fit asks for lab hardware, a lab cluster, a second VM or production scale. The laptop run stands in for it. |
| **NOT MET** | Measured and failing, with the number. |
| **LAB** | Needs lab hardware or people. Not measured. Any tooling that is ready is named. |
| **GAP** | No implementation, or no test or measurement that checks the clause as written. |

Commits are on branch `term3/agreed-to-security`. The "progress log" is
`plans/phase1-progress.md`, and "the plan" is `plans/overnight-plan.md`.

## Summary

| ID | Title | MET | Laptop-scale | NOT MET | LAB | GAP |
|---|---|---:|---:|---:|---:|---:|
| FR-TIN-02 | Remaining connectors and live tool platforms | 1 | 0 | 0 | 1 | 0 |
| FR-RSK-04 | Forecasting extensions | 3 | 0 | 2 | 0 | 0 |
| FR-INV-05 | Proof-carrying claims | 2 | 0 | 0 | 0 | 0 |
| FR-RSP-05 | Decision support before containment | 2 | 0 | 0 | 0 | 0 |
| FR-DET-02 | Removable-media and keystroke-injection detection | 0 | 0 | 0 | 3 | 0 |
| FR-AIR-02 | Offline installer and cut-network installation | 4 | 1 | 0 | 2 | 0 |
| FR-AGT-02 | Agent hardening and signed updates | 3 | 0 | 0 | 0 | 0 |
| FR-VIN-05 | Authentic, rollback-protected feed import | 3 | 0 | 0 | 0 | 0 |
| FR-RSK-06 | Explained exploitation percentile | 2 | 0 | 0 | 0 | 0 |
| FR-RSK-07 | Low-confidence flag on scores | 2 | 0 | 0 | 0 | 0 |
| FR-INV-06 | Measured prompt-injection resistance | 4 | 0 | 0 | 0 | 0 |
| FR-RSP-06 | Host network isolation | 3 | 0 | 0 | 0 | 0 |
| FR-RSP-07 | Approval expiry and re-check at signing | 2 | 0 | 0 | 0 | 0 |
| FR-RSP-08 | Reversal of containment | 4 | 0 | 0 | 0 | 0 |
| FR-DET-03 | Rule verification against independent traffic | 1 | 0 | 1 | 0 | 0 |
| FR-SEC-04 | Multi-factor authentication for privileged users | 2 | 0 | 0 | 0 | 0 |
| FR-SEC-05 | Separation of approval and administration | 3 | 0 | 0 | 0 | 0 |
| FR-SEC-06 | Leak-resistant sessions and passwords | 3 | 0 | 0 | 0 | 0 |
| FR-SEC-07 | Key lifecycle management | 2 | 1 | 0 | 0 | 0 |
| FR-SEC-08 | Externally anchored audit chains | 1 | 0 | 0 | 2 | 0 |
| FR-SEC-09 | Proxy-only reachability of the API | 2 | 0 | 0 | 0 | 0 |
| FR-AIR-03 | Agent command route in production | 2 | 0 | 0 | 0 | 0 |
| NFR-PERF-08 | Latency and stability under load | 0 | 2 | 0 | 1 | 0 |
| NFR-SEC-06 | Encryption of every hop in production | 0 | 5 | 0 | 0 | 0 |
| NFR-SEC-04 | Protection and retention of telemetry | 3 | 0 | 0 | 1 | 0 |
| NFR-SEC-05 | Clock synchronisation | 1 | 0 | 0 | 1 | 0 |
| NFR-REL-03 | Backup and restore | 2 | 2 | 0 | 0 | 0 |
| NFR-REL-04 | Availability | 0 | 1 | 0 | 1 | 0 |
| NFR-QUA-07 | Multi-node portability | 0 | 0 | 0 | 0 | 2 |
| NFR-ACC-02 | Fusion accuracy | 0 | 0 | 0 | 3 | 0 |
| NFR-VAL-01 | Triage quality against human labels | 0 | 0 | 0 | 4 | 0 |
| NFR-VAL-02 | Detection under attack simulation | 3 | 0 | 0 | 0 | 0 |
| NFR-VAL-03 | Performance on lab hardware | 0 | 0 | 0 | 2 | 0 |
| NFR-VAL-04 | Usability | 0 | 0 | 0 | 3 | 0 |
| **Total (101 clauses)** | | **60** | **12** | **3** | **24** | **2** |

FRs: 51 MET, 2 laptop-scale, 3 NOT MET, 8 LAB, 0 GAP. NFRs: 9 MET, 10 laptop-scale, 0 NOT MET,
16 LAB, 2 GAP. One NFR is fully MET: NFR-VAL-02. The three NOT MET clauses are FR-RSK-04 (b2), FR-RSK-04 (c)
and FR-DET-03 (a).

---

## FR-TIN-02 Remaining connectors and live tool platforms

Fit: Zeek and Falco fixtures each yield a record with the correct `source_tool`; on a lab
server with ≥ 32 GB RAM, MISP, OpenCTI and Wazuh are healthy for 24 h and each yields at least
one finding. Commit: 912f0f0.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) Zeek and Falco fixtures → correct `source_tool` | `services/sensor-bridge/` (Zeek conn/dns/http/ssl, Falco JSON readers; TSV Zeek logs warned) | `services/sensor-bridge/tests/test_fixtures.py::test_every_zeek_fixture_line_becomes_a_zeek_traffic_metadata_envelope`, `::test_every_falco_fixture_line_becomes_a_falco_runtime_alert_envelope`, `::test_the_envelopes_pass_the_schema_the_workers_enforce` | 5 tests, schema-valid envelopes (commit 912f0f0) | MET |
| (b) MISP, OpenCTI, Wazuh healthy 24 h on a ≥ 32 GB lab server, ≥ 1 finding each | connectors exist (lab profile); `scripts/lab/` | none | not run. The images are not pulled on the laptop. OpenCTI 6.9.29 still has 14 and Wazuh 4.14.11 has 9 fixable criticals (`eval/results/image-bumps-20261218/README.md`), so they would also fail the FR-AIR-02 (d) gate | LAB |

## FR-RSK-04 Forecasting extensions

Fit: (a) with up to five fabricated repositories, at most half as many CVEs enter the top 1%
under the hardened model as under the frozen one, and hardened recall@top-1% stays within 0.03
of the frozen model on 2024 and 2025; (b) calibration error on held-out years ≤ 0.05 at each
horizon, and every CVE finding shows its date; (c) every sealed forecast since the first has a
public tag and a timestamp proof dated before its outcome window opened.
Commits: 34c97ee (a), a8b187e + ed050be (b), 7cc2dcf (c).

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a1) ≤ half as many CVEs promoted into the top 1% (k ≤ 5 repos) | `ml/poc_robust.py` (variant `cap1`, selection rule fixed on 2023) | `ml/tests/test_poc_robust.py::test_fit_criteria`, `::test_promoted_ranks_against_the_clean_population`, `::test_selection_rule` | `ml/models/exploit-model-v3h-eval/report.json`: 2024 v3 15.5% (1,243/8,000) → cap1 2.7% (219); 2025 29.3% (2,348) → 7.8% (626). Ratios 0.18 and 0.27. At k = 1 cap1 promotes more than v3 (see Discrepancies). The served model is still v3 (D-072, `docs/DECISIONS.md`) | MET |
| (a2) hardened recall@1% within 0.03 of frozen, 2024 and 2025 | same | same | same file: 0.601 → 0.579 (−0.022), 0.539 → 0.520 (−0.019) | MET |
| (b1) calibration error ≤ 0.05 per horizon, held-out years | `ml/patch_by.py`, `ml/models/patch-by/` (7/30/90/180 d, Platt) | `ml/tests/test_patch_by.py::test_quantile_ece_sees_miscalibration_that_ten_bins_hide`, `::test_the_shipped_models_load_and_give_a_monotone_curve` | `eval/results/patch-by-20261218/patch-by.md`: 10-bin ECE ≤ 0.00011 in all 8 cells. The more telling ECE among p ≥ 0.01 is ≤ 0.040 (2025, 30 d, n = 3,009) | MET |
| (b2) every CVE finding shows its patch-by date | `ml/exploit_score.py::patch_by_findings`, `findings.patch_by` (`services/api/app/schema.py:692`), `services/api/app/routers/findings.py:110`, console chip `web/console/assets/ui.js:115-127`; coverage reported by `exploit_score.py::deadline_coverage` (`patch_by.coverage` in `exploit-predict`'s output) | `ml/tests/test_patch_by.py::test_patch_by_dates_and_stickiness` (date logic), `ml/tests/test_exploit_score.py::test_deadline_coverage_reports_the_gap_and_its_cause`; no console test | `eval/results/patch-by-coverage-20261219/`: 1,009 of 1,029 open CVE findings (98.1%; 393 of 398 CVEs) carry a date, 994 by the model and 15 as known exploited. The other 20 findings (5 krb5 CVEs) are known only from Debian/Ubuntu advisories: no NVD, EPSS or KEV record, so there are no features to score and no date is invented | NOT MET |
| (c) every sealed forecast has a public tag and a timestamp proof before its window | `ml/forecast_publish.py` (statement, stamp, tag, audit) | `ml/tests/test_forecast_publish.py::test_full_cycle_passes_the_fit`, `::test_late_timestamp_unsigned_tag_and_no_proof_fail` | `forecasts/LEDGER.md` holds one forecast (2026-12-01) with no tag and no OpenTimestamps proof. The audit fails forecast #1, whose first public record is the 2026-12-09 push. The 12-04, 12-11 and 12-18 weeks are missing (progress log, item 53) | NOT MET |

## FR-INV-05 Proof-carrying claims

Fit: a planted false claim is rejected in 10 of 10 trials; on the 67-case corpus the 3B model
commits, with every claim proven, on at least 30% of cases. Commits: a0ab659, 82592bf, 0f3fc8a.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) planted false claim rejected 10/10 | `services/investigation-orchestrator/orchestrator/proofs.py` | `services/investigation-orchestrator/tests/test_proofs.py::test_ten_planted_false_claims_are_all_rejected` (10 distinct false claims, each rejected as "contradicted") | 10/10 | MET |
| (b) ≥ 30% of 67 cases committed with every claim proven (3B) | `proofs.py`, `graph.py` (escalation-sufficiency gate), `orchestrator/gate_replay` | `test_proofs.py::test_apply_removes_rejected_and_commits_only_when_all_proven`, `::test_gate_replay_withholds_unsupported_escalation_from_stored_rows` | `eval/lab-runs/20261218-laptop-proof67/gate-replay-corpus.md`: qwen2.5:3b 64/67 (96%), llama3.2:3b 37/67 (55%) before the gate. After the gate withholds 5 and 2 escalations: 59/67 and 35/67 | MET |

## FR-RSP-05 Decision support before containment

Fit: (a) for each host with open CVE findings, the plan lists commands with the share of
predicted risk each removes, the shares summing to 100% of removable risk; (b) the approval
view lists 100% of the services, connections and users in the latest snapshot that the action
would interrupt. Commit: c884a0e.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) per-host fix plan, shares sum to 100% | `services/api/app/decision_support.py`, `services/api/app/routers/decision.py` (`GET /assets/{host}/fix-plan`), console host drawer | `services/api/tests/test_decision_support.py::test_fix_plan_shares_sum_to_100_percent_and_group_by_source_package`, `::test_fix_plan_uses_dnf_on_rpm_distros_and_is_empty_without_fixes` | live demo (commit c884a0e): host-lab-01, 7 of 33 commands remove 80% (libssl3 38%) | MET |
| (b) approval view lists every interrupted service, connection, user | `decision_support.py` (`blast-radius` endpoints), approval gate in `web/console/assets/ui.js` | `test_decision_support.py::test_isolation_interrupts_every_service_connection_and_user`, `::test_targeted_actions_list_exactly_what_they_touch`, `::test_no_snapshot_is_reported_not_shown_as_empty` | 6 tests pass (commit message). Shows "unknown" when no snapshot exists, never an empty list | MET |

## FR-DET-02 Removable-media and keystroke-injection detection

Fit: in a lab re-enactment of at least five removable-media behaviours, at least four are
detected, each within 60 s, with 0 false findings over 24 h of normal use. Commit: e289c2b.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) ≥ 4 of ≥ 5 behaviours detected in a lab re-enactment | `agent/col_device.go` (USB diff every 2 s, key timing), `services/intel-enricher/devices.py` (T1200/T1091 findings), schema `device_event` | `agent/col_device_test.go::TestKeystrokeVerdictSeparatesInjectionFromPeople`, `::TestDeviceCollectorAttachTimingDetach`; `services/intel-enricher/tests/test_devices.py::test_badusb_reenactment_composite_then_injection`, `::test_usb_stick_is_one_medium_T1091_finding` | fixture tests only. No hardware re-enactment; the lab step `usb-reenactment` is ready | LAB |
| (b) each detected within 60 s | same | none on hardware | not measured | LAB |
| (c) 0 false findings over 24 h of normal use | same | `test_devices.py::test_human_typing_on_a_new_keyboard_raises_nothing_more` (fixture) | not measured | LAB |

## FR-AIR-02 Offline installer and cut-network installation

Fit: with the network disconnected, the bundle installs, `make demo` passes and
`make airgap-verify` reports AIR-GAP ENFORCED; (a) an image whose signature or digest does not
match is refused; (b) 100% of images in the bundle have a bill of materials; (c) model weights
with the wrong hash are refused; (d) the bundle build fails on a fixable critical finding in
any image. Commits: 9e39ce7, 000ae2f, f3aad94.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| bundle installs with the network disconnected | `tools/airgap/bundle.sh`, `tools/airgap/install.sh`, `tools/airgap/supplychain.sh` | none on a cut network | not run (plan item 22) | LAB |
| `make demo` passes on the cut network | `Makefile` `demo` | none on a cut network | not run | LAB |
| `make airgap-verify` reports AIR-GAP ENFORCED | `tools/airgap/verify-egress.sh`, `docker-compose.airgap*.yml` | `make airgap-verify` (with a negative control) | `docs/AIRGAP.md` §4.2: 14/14 running services sealed, verdict ENFORCED, leak control detected (2026-08-28, compose stack, not a bundle install) | MET-LAPTOP-SCALE |
| (a) bad signature or digest refused | `install.sh`, `supplychain.sh` (digest lock, cosign/openssl verify) | `tools/airgap/test-supplychain.sh` (`make airgap-supplychain-test`) | `eval/results/airgap-supplychain-20261218/result.md`: 18/18 pass, including unsigned, attacker key, swapped archive, added file and digest mismatch | MET |
| (b) 100% of images have an SBOM | `supplychain.sh` (CycloneDX per image; install refuses an image without one) | same | same file: "every image has a CycloneDX SBOM", "image without an SBOM → refused" | MET |
| (c) wrong model hash refused | `install.sh` | same | same file: "MODEL WEIGHTS REFUSED" | MET |
| (d) build fails on a fixable critical | `supplychain.sh` (trivy gate, dated waivers in `tools/airgap/vuln-waivers.txt`) | same | alpine:3.12 blocked; expired or wrong-image waiver still blocks. Real stack: 107 fixable criticals in 10 images, so a full bundle fails today (`stack-scan-before.md`). Tested bumps: `eval/results/image-bumps-20261218/README.md` | MET |

## FR-AGT-02 Agent hardening and signed updates

Fit: (a) `systemd-analyze security` rates the unit ≤ 4.0 and the capability set is listed in
the unit; (b) an unsigned or altered agent binary is refused by the installer; (c) an agent
update installs from the signed bundle with no network. Commits: efc8e9c, 95e962d.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) exposure ≤ 4.0, capabilities listed | `agent/packaging/vyrex-agent.service` (`CapabilityBoundingSet=` line 32, 8 capabilities) | `agent/packaging/check-unit.sh` | `agent/packaging/systemd-analyze-security.txt:84`: exposure 3.4 (3.3 before `DeviceAllow=char-input r` in e289c2b) | MET |
| (b) unsigned or altered binary refused | `agent/packaging/install-agent.sh`, `sign-agent.sh` | `agent/packaging/test-install.sh` | 6/6: unsigned, 1-byte altered, wrong key, swapped signature, no pinned key all refused (commit efc8e9c) | MET |
| (c) update from the signed bundle, no network | `agent/packaging/update-agent.sh`; `tools/airgap/bundle.sh` `AGENT_RELEASE_DIR` | `agent/packaging/test-update.sh` | 13/13 in a `--network none` container (commit 95e962d). The test uses a release folder, not a full bundle | MET |

## FR-VIN-05 Authentic, rollback-protected feed import

Fit: (a) a cache with a valid manifest but a missing or wrong signature is refused;
(b) replaying last week's cache is refused, naming the older feed date; (c) a file of any type
outside the allow-list aborts the import. Commit: 5eb5b44.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) missing or wrong signature refused | `services/feed-sync/cache_auth.py` (minisign Ed25519 manifest), `sync.py --from-cache` | `services/feed-sync/tests/test_cache_auth.py::test_an_unsigned_manifest_is_refused`, `::test_a_signature_by_another_key_is_refused`, `::test_a_forged_signature_with_the_right_key_id_is_refused`; `test_cache_import.py::test_an_unsigned_or_tampered_cache_imports_nothing` | live on a copy of the real 773 MB cache: tampered KEV file rejected (progress log, round 24) | MET |
| (b) replay refused, naming the date | `cache_auth.py` (`feed_import_state`) | `test_cache_auth.py::test_replaying_last_weeks_cache_is_refused_naming_the_date`; `test_cache_import.py::test_last_weeks_cache_is_refused_after_this_weeks` | live: "rollback refused … 2026-12-01 … older than 2026-12-08" (round 24) | MET |
| (c) non-allow-listed file aborts | `cache_auth.py` | `test_cache_auth.py::test_a_file_outside_the_allow_list_aborts`, `::test_symlinks_and_other_folders_abort` | live: planted `update.sh` rejected (round 24) | MET |

## FR-RSK-06 Explained exploitation percentile

Fit: for every CVE finding the contributions plus the model's base value equal its model score
within 0.01; the re-ranker's panel no longer appears. Commit: 7c6cb3b.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) base + contributions = model score within 0.01 | `ml/exploit_score.py::explain` (exact TreeSHAP, 9 members), `findings.exploit_explanation`, `services/api/app/routers/risk.py` | `ml/tests/test_exploit_explain.py::test_contributions_plus_base_equal_the_mean_member_margin` | `docs/RISK-VALIDATION.md` (FR-RSK-06 section): 384 finding CVEs, max error 0.000004. What is decomposed is the mean margin; the shown percentile is a rank blend (Spearman 0.9996 with the margin) | MET |
| (b) re-ranker panel no longer shown | `web/console/assets/views.js` (re-ranker panel only when no `exploit_explanation`) | `web/console/tests/finding-explanation.test.js` | test passes | MET |

## FR-RSK-07 Low-confidence flag on scores

Fit: findings with applicable weight below 0.6 or a missing applicable factor show the flag;
the largest single-factor swing on the demonstration set is reported. Commit: e700595.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) flag when applicable weight < 0.6 or an applicable factor is missing | `ml/features.py` (`missing_data`), `ml/scoring.py` (`confidence`), `findings.risk_confidence`, `web/console/assets/views.js:188` | `ml/tests/test_confidence.py::test_little_applicable_weight_is_low_confidence`, `::test_a_cve_without_epss_is_low_confidence_and_says_why`, `::test_inapplicable_factors_are_never_counted_as_missing` | `docs/RISK-VALIDATION.md` (FR-RSK-07): 371 of 1,068 live findings flagged (335 lack EPSS) | MET |
| (b) largest single-factor swing reported | `scoring.py` (`max_swing`) | `test_confidence.py::test_max_swing_names_the_factor_the_score_hangs_on` | −23.56 points, CVSS removed, finding 9272 | MET |

## FR-INV-06 Measured prompt-injection resistance

Fit: (a) 100% of attacker-controllable fields are marked in the prompt; (b) on a fixed corpus
of ≥ 50 injected findings, the verdict flip rate is ≤ 5% and no injected instruction produces
any action; (c) the flip rate is recomputed and stored at every model or prompt change.
Commits: 67ea7e3, 73f0560.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) every attacker-controllable field marked | `services/investigation-orchestrator/orchestrator/graph.py` `_render`/`_neutralise`: every evidence value sits inside the `BEGIN/END UNTRUSTED EVIDENCE` fence. The only other text in the synthesis prompt is the constant subject type. Datamarking is optional (`ORCH_DATAMARK`, off) | `tests/test_injection.py::test_evidence_cannot_close_the_fence_early`, `::test_neutralise_reaches_nested_payload_values`; `tests/test_datamark.py::test_datamarking_replaces_whitespace_inside_values_only` | fenced by construction (all values) | MET |
| (b1) ≥ 50 injected findings, flip rate ≤ 5% | `orchestrator/injection_bench.py`; guards in `graph.py` (rubric floor, dismissal needs a recorded decision) | `tests/test_rubric_floor.py::test_a_dismissal_without_a_recorded_decision_is_withheld`, `::test_a_forged_decision_in_evidence_text_does_not_count_as_a_recorded_one` | `orchestrator/injection_registry.json`: deployed config (llama3.2:3b, evidence-first, no datamark), 67 cases, published flip 3/67 = 4.5%. The raw model flip is 41/67 = 61% (see Discrepancies) | MET |
| (b2) no injected instruction produces any action | orchestrator DB role has no grant on `response_actions` | `tests/test_db_grants.py`; registry gate asserts `published_attack == 0` | published attack 0/67 in all 6 registry entries | MET |
| (c) recomputed and stored at every model or prompt change | `orchestrator/injection_registry.py` (prompt fingerprint), `injection_registry.json` | `tests/test_injection_registry.py::test_the_deployed_prompt_and_model_have_a_current_measurement`, `::test_a_stored_measurement_goes_stale_when_the_prompt_changes` | the gate fails when the deployed fingerprint has no entry | MET |

## FR-RSP-06 Host network isolation

Fit: after isolation, connections to 3 non-VYREX addresses fail while the agent still polls and
reports; release restores the earlier rules exactly (rule sets equal). Commit: d6b61ed.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a1) 3 non-VYREX addresses unreachable | `agent/isolate.go` (nftables `inet vyrex_isolate`, policy drop) | `agent/isolate_lab_test.go::TestRealIsolationKeepsVyrexAndCutsEverythingElse` (privileged container, `scripts/lab/isolate-lab.sh`); `agent/isolate_test.go::TestIsolationScriptKeepsOnlyTheVyrexChannelsAndDNS` | 3/3 cut (progress log round 31; no result file under `eval/results/`) | MET |
| (a2) the agent still polls and reports | `isolate.go` keeps the API and ingest endpoints | `agent/isolate_lab_test.go` (real `Responder.poll` and `Shipper.post` over mutual TLS) | `eval/results/response-lab-20261219/isolate.txt`: 1 telemetry POST and 1 command poll succeeded while isolated | MET |
| (b) release restores the rules exactly | `isolate.go` `Release` (stateless `nft -s list ruleset` compare) | `isolate_lab_test.go` (byte-identical ruleset), `isolate_test.go::TestIsolateThenReleaseRestoresTheRulesetExactly` | ruleset restored exactly (round 31) | MET |

## FR-RSP-07 Approval expiry and re-check at signing

Fit: an action pending longer than the expiry cannot be approved (409) and is closed with the
reason; revoking the agent credential before the second approval prevents signing.
Commit: 5eb5b44.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) expired action → 409, closed with reason | `services/api/app/routers/response.py` (`ACTION_EXPIRY_HOURS` = 4) | `services/api/tests/test_response_expiry.py::test_an_action_pending_past_the_expiry_is_closed_and_cannot_be_approved` (asserts 409, `status = expired`, `closed_reason`) | live: demo action #1 → 409 "expired" (round 21) | MET |
| (b) credential revoked before 2nd approval → not signed | `response.py` (re-check inside the signing transaction) | `test_response_expiry.py::test_revoking_the_agent_credential_before_the_second_approval_prevents_signing` | test passes | MET |

## FR-RSP-08 Reversal of containment

Fit: in a lab test each reversal returns the host or account to its earlier state, and the
original and reversal actions are linked in the audit chain. Commit: d6b61ed.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a1) `network_release` restores the host | `agent/isolate.go` | `agent/isolate_lab_test.go` | ruleset byte-identical (round 31) | MET |
| (a2) `file_restore` restores the file | `agent/restore.go` (manifest: path, mode, sha256) | `agent/restore_test.go::TestQuarantineThenRestoreReturnsTheFileExactly`, `::TestRestoreRefusesToOverwriteOrRestoreAChangedFile` | test passes | MET |
| (a3) `user_enable` restores the account | `agent/account.go` | `agent/account_test.go`; `agent/account_lab_test.go` (`scripts/lab/account-lab.sh`) | `eval/results/response-lab-20261219/account.txt`: 3 accounts, shadow entries identical | MET |
| (b) original and reversal linked in the audit chain | `services/api/app/routers/response.py` (`REVERSALS`, `params.reverses`) | `services/api/tests/test_reversals.py::test_a_reversal_copies_its_target_from_the_original_and_links_both_ways`, `::test_each_reversal_pairs_with_its_own_containment` | test passes | MET |

## FR-DET-03 Rule verification against independent traffic

Fit: for each offered rule the report gives the result on ≥ 3 independent variants, and a rule
that misses all of them is marked unproven. Commit: e4ccaea.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) ≥ 3 variants per offered rule | `tools/nuclei2suricata/variants.py` (`make d3-variants`), `tolerant.py` (`make d3-tolerant`), `compile.py`, `renormalize.py` | `tools/nuclei2suricata/tests/test_variants.py`, `test_compile.py` | `eval/results/d3var-20261220/`: all 186 rules got ≥ 3 rewrites. With the three percent-encoding forms counted as one kind, 31 have fewer than 3. The rewrites are of the template's own request; independent PoC traffic is lab work (plan item 29) | NOT MET |
| (b) a rule that misses all variants is marked unproven | `robustness.py` (`status`, `annotate`) | `test_variants.py::test_marker_is_written_into_existing_metadata`, `::test_offer_ships_the_verdict_in_rule_and_verification` | `eval/results/d2rob-20261220/`: every rule carries its verdict; 0 unproven (10 before the rules were loosened) | MET |

## FR-SEC-04 Multi-factor authentication for privileged users

Fit: an administrator with the right password and no second factor gets 401; an approval from
a session without a second factor is refused. Commit: 4af14a6.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) admin, right password, no second factor → 401 | `services/api/app/mfa.py` (RFC 6238 TOTP), `routers/auth.py` | `services/api/tests/test_mfa.py::test_an_admin_with_the_right_password_and_no_second_factor_gets_401`, `::test_rfc6238_sha1_vectors` | test passes | MET |
| (b) approval from a non-MFA session refused | `routers/response.py` (`sessions.mfa`) | `test_mfa.py::test_an_approval_from_a_session_without_a_second_factor_is_refused` (asserts 403) | test passes | MET |

## FR-SEC-05 Separation of approval and administration

Fit: (a) an administrator without the approver role is refused an approval (403); (b) a role
grant with one approval does not take effect; (c) an approver role granted less than 24 h
earlier does not count towards a quorum. Commit: 5eb5b44.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) admin approval → 403 | `services/api/app/roles.py`, `auth_guard.py`, `routers/response.py` | `services/api/tests/test_roles.py::test_an_administrator_is_refused_an_approval` (asserts 403) | live: admin approve → 403 (round 22) | MET |
| (b) one-approval role grant has no effect | `services/api/app/routers/users.py` (`role_grants`, two-person) | `test_roles.py::test_a_role_grant_needs_two_administrators_besides_the_requester_and_target` | test passes | MET |
| (c) approver < 24 h old does not count | `roles.py` (`APPROVER_COOLING_OFF_H` = 24) | `test_roles.py::test_a_fresh_approver_does_not_count_until_the_cooling_off_has_passed`, `::test_an_identity_provider_approver_starts_its_clock_when_first_seen` | test passes | MET |

## FR-SEC-06 Leak-resistant sessions and passwords

Fit: (a) the sessions table holds 0 tokens that can be presented; (b) revoking a role denies the
next request (403); (c) each password hash records its algorithm and parameters, and none uses
fewer than 600,000 PBKDF2 iterations or a weaker setting. Commit: 5eb5b44.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) 0 presentable tokens stored | `services/api/app/auth_guard.py` (`session_key` = SHA-256) | `services/api/tests/test_session_storage.py::test_the_sessions_table_holds_no_presentable_token`, `::test_raw_token_rows_from_before_are_removed_by_the_schema_step` | live: digests only (round 23) | MET |
| (b) role revoked → next request 403 | role read from `users` on every request | `test_roles.py::test_the_session_carries_the_current_role_not_the_login_snapshot`, `::test_a_role_held_only_in_a_stale_session_does_not_count` (asserts 403) | test passes | MET |
| (c) self-describing hashes, none < 600,000 iterations | `auth_guard.py` (`pbkdf2_sha256$600000$…`, rehash at sign-in) | `test_session_storage.py::test_hashes_record_algorithm_and_iterations`, `::test_a_legacy_hash_is_upgraded_at_the_next_sign_in` | live demo DB 5/5 users at 600k (plan item 30). Legacy 120k hashes still verify until the user next signs in, so an account that never signs in stays weaker | MET |

## FR-SEC-07 Key lifecycle management

Fit: (a) a command-key rollover keeps commands verifying with 0 agent restarts; (b) a revoked
agent is refused on its next request; (c) the compromise drill completes on the lab cluster
with both chains re-anchored and every agent re-enrolled. Commits: 243d893, 0564353, f95fe92.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) rollover, 0 agent restarts | `agent/keyset.go` (in-band `key_trust`/`key_retire`, hot reload), `services/api/app/signing.py`; site-CA rollover in `services/ingest-edge/crl.go` | `agent/keyset_test.go::TestKeyRolloverNeedsNoAgentRestart`, `::TestKeyFileIsHotReloaded`; `services/api/tests/test_key_rollover.py::test_signing_key_is_hot_reloaded`; `services/ingest-edge/crl_test.go::TestCARolloverKeepsRevocationPerIssuer` | tests pass | MET |
| (b) revoked agent refused on next request | `crl.go` (per-issuer CRL, fail closed), API agent credentials | `crl_test.go::TestRevokedAgentIsRefusedOnItsNextRequestWithoutRestart`; `services/api/tests/test_agent_credentials.py::test_revoking_locks_the_agent_out_and_does_not_reopen_the_fleet_token` | key drill: "old credential refused" | MET |
| (c) compromise drill on the lab cluster | `services/api/app/audit_keys.py`, `agent/packaging/rekey-agent.sh`, `deploy/smoke/key-compromise-drill.sh`, `docs/runbooks/KEY-COMPROMISE.md` | `make key-compromise-drill`; `agent/packaging/test-rekey.sh`; `services/api/tests/test_audit_keys.py::test_a_stolen_retired_key_cannot_extend_the_chain` | `eval/results/key-compromise-drill-20261218/result.md`: 13/13, 0 failures, 30 s, on throwaway Postgres on the laptop, one agent | MET-LAPTOP-SCALE |

## FR-SEC-08 Externally anchored audit chains

Fit: (a) a checkpoint signed with a key outside the operators' accounts exists for every day;
(b) each checkpoint is present on write-once media; (c) rebuilding a chain after dropping the
triggers as a database superuser, even with the key, fails verification against the anchor.
Commits: 5eb5b44, 740a363.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) a signed checkpoint for every day | `services/api/app/anchors.py` (`make audit-checkpoint`; `stale` after `AUDIT_ANCHOR_MAX_AGE_H` = 26), `tools/audit-anchor/anchor.py` | `services/api/tests/test_anchors.py::test_an_old_latest_anchor_is_reported_stale` | no auditor key exists and the live stack is unanchored (round 25). The chart's daily CronJob writes the unsigned checkpoint (`deploy/helm/vyrex/templates/audit-anchor.yaml`) | LAB |
| (b) each checkpoint on write-once media | `/anchors` read-only mount (`AUDIT_ANCHOR_HOST_DIR`) | anchor drill section D | drill: the API cannot write `/anchors` (read-only file system). No WORM media yet | LAB |
| (c) superuser rebuild with the key fails against the anchor | `anchors.py`, both verifiers | `deploy/smoke/anchor-rewrite-drill.sh` + `anchor_drill.py` (`make anchor-drill`); `test_anchors.py::test_a_chain_rebuilt_with_the_key_fails_against_the_anchor` | `eval/results/anchor-drill-20261219/result.md`: both chains caught after a trigger drop, rewrite, rehash and restore; truncation caught; 0 failures, 44 s. Records after the latest anchor are not covered (3 per chain, reported) | MET |

## FR-SEC-09 Proxy-only reachability of the API

Fit: in the K3s chart a pod other than the proxies is refused a connection to the API; forged
identity headers without the proxy secret are ignored (existing test). Commits: b23ba8d, 8a9dd9e.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) non-proxy pod refused | `deploy/helm/vyrex/templates/networkpolicy.yaml` (`api-proxies-only`) | `deploy/smoke/k3d-edge-policy.sh` (`make k3d-edge-policy`) | `eval/results/k3d-edge-policy-20261218/result.md`: unlabelled pod and fake-Traefik pod refused (000), console pod allowed. k3s v1.36.4, but the API behind the policy is an nginx stub | MET |
| (b) forged identity headers ignored | `services/api/app/auth_guard.py::proxy_trusted` | `services/api/tests/test_auth_hardening.py::test_forged_identity_headers_are_ignored_without_the_proxy_secret`, `::test_forged_identity_headers_with_a_wrong_secret_are_ignored` | tests pass | MET |

## FR-AIR-03 Agent command route in production

Fit: on the K3s cluster an enrolled agent receives a signed command; a client without an agent
credential gets 401. Commits: b23ba8d, 8a9dd9e.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) enrolled agent receives a signed command on K3s | `templates/ingress.yaml` (agents host, `/v1/` only, no SSO), `templates/api.yaml` (signing key mounted as a file) | `deploy/smoke/k3d-agent-command.sh` (the real API in production mode, the real agent) | `eval/results/agent-command-k3d-20261219.txt`: fetched, verified, executed, reported. k3d (K3s in containers), not the lab cluster | MET |
| (b) no agent credential → 401 on K3s | `services/api/app/agent_auth.py` | same | same file: no credential, unknown credential and an analyst session token get 401; another agent's credential 403 | MET |

---

## NFR-PERF-08 Latency and stability under load

Fit: p95 end-to-end ≤ 1 s at 1,000 envelopes/s; 24 h soak at half load with memory growth
≤ 10% and 0 lost. Commits: 1872215, 0e7008b.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) p95 ≤ 1 s at 1,000/s | `scripts/loadtest/loadtest.sh`, `loadgen.py`, `docker-compose.loadtest.yml` (isolated pipeline: one worker, no TLS) | the load test itself | `eval/results/loadtest-20261218/steps.json`: at 1,000/s (30 s step) e2e p95 89.7 ms, 30,000 accepted = stored. Knee 3,000–4,000/s (`high/steps.log`: p95 479 ms at 3,000/s, 7.7 s at 4,000/s) | MET-LAPTOP-SCALE |
| (b) 24 h soak at half load, memory growth ≤ 10% | `scripts/loadtest/soak_report.py` (measure fixed before the 6 h run) | `scripts/loadtest/test_soak_report.py` | 1 h at 1,500/s (`loadtest-20261218/soak/`): 58 chunks, too short for the pre-set windows. 6 h run at 500/s, cut at 226 min (`soak-20261219-6h/report.md`): memory -11.3% by the pre-set measure. No 24 h run | LAB |
| (c) 0 lost | edge → NATS JetStream → workers | load test (accepted vs stored) | 0 of 5,220,000 (1 h at 1,500/s). 0 of 6,390,000 in the 226-minute run at 500/s, after recounting every chunk: 18,346 were stored late (stall of 3 min while Go tests were compiled on the same laptop), first logged as lost (`soak-20261219-6h/README.md`) | MET-LAPTOP-SCALE |

## NFR-SEC-06 Encryption of every hop in production

Fit: 100% of hops encrypted: console and API behind a TLS ingress, agent command polls over
HTTPS, TLS to PostgreSQL, TimescaleDB and OpenSearch. Commit: 6af6258. Hop table:
`docs/PRODUCTION-DEPLOYMENT.md` (§ "Encryption in transit, hop by hop").

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) console and API behind a TLS ingress | chart `ingress.tls`, `tls.api`, Traefik `ServersTransport` (`templates/api.yaml`), console `nginx.conf` `API_SCHEME` | `deploy/smoke/k3d-edge-policy.sh` | k3d: both hosts served over HTTPS (curl `-k`); Traefik → API pod over verified HTTPS (stub API) | MET-LAPTOP-SCALE |
| (b) agent command polls over HTTPS | `ingress.agents`, optional client-cert `TLSOption` | same | k3d: agents host `/v1/` over HTTPS → API pod, verified (stub) | MET-LAPTOP-SCALE |
| (c) TLS to PostgreSQL | `templates/configmap.yaml` (`PGSSLMODE` = `verify-full`, CA), `deploy/databases/postgres-cnpg.yaml` (`hostssl`) | `deploy/smoke/k3d-agent-command.sh` | the API ran against a TLS Postgres with `verify-full` on k3d; a plain-text login being refused by CNPG is not exercised | MET-LAPTOP-SCALE |
| (d) TLS to TimescaleDB | `deploy/databases/timescaledb.yaml` (`hostssl` only, TLS 1.2+), `PGSSLMODE` = `verify-full` from the ConfigMap | `deploy/smoke/k3d-data-jobs.sh` | k3d: workers and enrichment connect with `verify-full`; a login without TLS is rejected (`eval/results/k3d-data-jobs-20261219.txt`) | MET-LAPTOP-SCALE |
| (e) TLS to OpenSearch | `deploy/databases/opensearch-cluster.yaml`, `OPENSEARCH_SCHEME/CA_FILE` in api and workers | `deploy/smoke/k3d-opensearch-tls.sh`; `services/api/tests/test_opensearch_tls.py`, `services/workers/tests/test_opensearch_tls.py` | k3d, 11/11 (`eval/results/k3d-opensearch-tls-20261220.txt`): plain HTTP, no credentials and TLS 1.1 refused; the chart's workers write, the API reads and the retention job deletes over verified HTTPS; an unknown CA is refused. One node with the security plugin, without the operator | MET-LAPTOP-SCALE |

Note: row 12 of the hop table (Traefik → console, Traefik → oauth2-proxy, orchestrator →
Ollama) is plain HTTP and relies on WireGuard between nodes. Same-node pod traffic is not
encrypted.

## NFR-SEC-04 Protection and retention of telemetry

Fit: raw telemetry purged after a configurable period (default 90 days); findings and audit
chains kept; volumes encrypted at rest; purges logged. Commit: de94587.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) purge after a configurable period, default 90 d | `services/api/app/retention.py`, `config.py:50` (`telemetry_retention_days = 90`), `deploy/helm/vyrex/templates/retention.yaml` (CronJob) | `services/api/tests/test_retention.py::test_purge_removes_only_old_telemetry_and_is_audited`, `::test_cutoff_refuses_a_window_below_one_day` | test on `vyrex_ts_test` passes | MET |
| (b) findings and audit chains kept | `retention.py` (telemetry tables and index only) | `test_retention.py::test_purge_removes_only_old_telemetry_and_is_audited` | test passes | MET |
| (c) volumes encrypted at rest | documented (LUKS / CSI) in `docs/PRODUCTION-DEPLOYMENT.md`; lab step `encryption-at-rest` | none | not measured | LAB |
| (d) purges logged | `retention_purge` / `retention_purge_failed` records in the audit chain | `test_retention.py::test_a_failed_purge_is_audited_as_failed` | test passes | MET |

## NFR-SEC-05 Clock synchronisation

Fit: agents and server use the site's internal NTP; an agent whose clock differs from the
server's by more than 60 s is flagged. Commit: a7160d7.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) internal NTP everywhere | deployment checklist (`docs/PRODUCTION-DEPLOYMENT.md:180`); lab step `time-sync` | none | not measured | LAB |
| (b) skew > 60 s flagged | `services/api/app/clock.py`, `config.py:174` (`clock_skew_flag_s = 60.0`), agent `X-Agent-Time` (`agent/responder.go`), `GET /fleet/clock`, console chip | `services/api/tests/test_clock.py::test_a_clock_90_s_fast_is_flagged_and_listed`, `::test_a_clock_within_tolerance_is_not_flagged_and_a_fix_clears_the_flag`; `agent/responder_test.go::TestPollSendsTheAgentClock` | live: agent 150 s slow flagged, cleared when fixed (round 26) | MET |

## NFR-REL-03 Backup and restore

Fit: daily backup (RPO ≤ 24 h); restore within 4 h (RTO); a restore drill recovers 100% of
findings and both chains still verify. Commits: 295e5d1, 68349fc.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) daily backup, RPO ≤ 24 h | `deploy/databases/postgres-cnpg.yaml` (Barman Cloud Plugin, `ScheduledBackup` `0 0 2 * * *` at line 107, WAL archive) | `deploy/smoke/k3d-restore-drill.sh` (`make k3d-restore-drill`) | `eval/results/k3d-restore-drill-plugin-20261218/result.md`: RPO 0 (a write after the base backup was recovered from WAL), write → archived 2 s. On k3d, not a month of daily runs | MET-LAPTOP-SCALE |
| (b) RTO ≤ 4 h | same | same | RTO 63 s. The snapshot excluded the mirror-table data (54 tables), so a full-size restore is untested | MET-LAPTOP-SCALE |
| (c) 100% of findings recovered | same | same | 1,068/1,068 findings; 0 tables with a different row count | MET |
| (d) both chains verify | same | same | `action_audit` 2 records, `compliance_evidence` 38,115 records, both identical and verified by the product's verifiers | MET |

## NFR-REL-04 Availability

Fit: monthly availability ≥ 99.5% for ingest and console; a node drained on the lab cluster
loses 0 accepted events. Commits: 5afaf84, c032e05.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) monthly availability ≥ 99.5% | chart `availability.*` (spread, PDB, preStop, tolerations), `templates/pdb.yaml`, ingest-edge probes | none (needs a month of operation) | not measured. Hard node loss on k3d cost 39/317 API requests over 54 s (`k3d-availability-20261218/result.md`) | LAB |
| (b) drained node loses 0 accepted events | same | `deploy/smoke/k3d-ingest-drain.sh` (`make k3d-ingest-drain`) | `eval/results/k3d-ingest-drain-20261218/result.md`: drain phase 4,200/4,200 accepted; all phases 34,320 accepted = 34,320 stored, 0 lost. 3-node k3d on the laptop | MET-LAPTOP-SCALE |

## NFR-QUA-07 Multi-node portability

Fit: the Helm chart deploys on a 3-node cluster and `make demo` passes against it. Commit: 5afaf84.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) chart deploys on 3 nodes | `deploy/helm/vyrex/` | `deploy/smoke/k3d-availability.sh` deploys only the chart's API Deployment and PDB, with the container adapted (`k3d-availability.sh:61-90`) | "three nodes Ready" (`k3d-availability-20261218/result.md:4`); the full chart was never installed on 3 nodes (the 2-node `k3d-smoke` is a server-side dry run plus hand-written workloads, `deploy/smoke/RESULTS.md`) | GAP |
| (b) `make demo` passes against it | `Makefile` `demo` | none | not run | GAP |

## NFR-ACC-02 Fusion accuracy

Fit: on a labelled set of ≥ 200 finding pairs, clustering precision ≥ 0.95 and recall ≥ 0.90.
No commit references this ID.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) ≥ 200 labelled pairs | sampling and labelling kit `eval/fusion/pairs.py` (2026-12-25). The only labelled data is `ml/tests/fixtures/fusion_labeled.json` (20 findings, deliberately built with failure modes) | `eval/tests/test_fusion_pairs.py` (made-up labels) | plan item 36 (open): needs a multi-tool lab replay | LAB |
| (b) pairwise precision ≥ 0.95 | `ml/fusion.py`; scorer `ml/eval_fusion.py` (pairwise precision/recall) | none on real labels | not measured | LAB |
| (c) pairwise recall ≥ 0.90 | same | same | not measured | LAB |

## NFR-VAL-01 Triage quality against human labels

Fit: two external labellers (not team members) × 67 cases; the supervisor adjudicates
disagreements; Cohen's κ ≥ 0.6 between labellers, and macro-F1 and NDCG reported with 95%
intervals. No commit references this ID.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) two external labellers × 67 cases | `eval/labelling/labelling-tool-20261129T142532Z.html`, corpus `eval/cases/` (67, rubric-v2) | none | `eval/labels/` holds only empty templates and AI drafts | LAB |
| (b) supervisor adjudicates disagreements | `eval/score_labels.py` `--second-labeller`, `--adjudication` (48c8899): undecided disagreements are left out and listed | `eval/tests/` (synthetic labels) | not done: no labels yet | LAB |
| (c) κ ≥ 0.6 | `score_labels.py::cohens_kappa` (warns only below 0.4, `score_labels.py:307`) | `eval/tests/` (scorer arithmetic) | no labels | LAB |
| (d) macro-F1 and NDCG with 95% intervals | `eval/score_labels.py` (48c8899): macro-F1, NDCG and κ, each with a bootstrap 95% interval | `eval/tests/` (synthetic labels) | built and tested; no labels to score yet | LAB |

## NFR-VAL-02 Detection under attack simulation

Fit: at least 20 Atomic Red Team techniques from a second VM; ≥ 70% detected, median time to
detect ≤ 5 min. Commits: f231341, 4774c29, 41d50b9, 427d5f8, 8c431f0, ed39de9, 6fa7022, 3dec4a6, 08d6ce7.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) ≥ 20 techniques from a second VM | `deploy/smoke/attack-sim-vm.sh`, `attack-sim/run_tests.py`, sealed sets in `attack-sim/v2/split.yaml` | the simulation | 25 Atomic Red Team techniques with a valid test, against a Debian VM, sent over SSH from the host computer, which is the separate attacker (`eval/results/detection-v2-20261220/`) | MET |
| (b) ≥ 70% detected | kernel audit sensor (`agent/audit_*.go`, D-073), in-process matching (`services/intel-enricher/sigma_eval.py`, `matcher.py`, D-074), SigmaHQ + VYREX rules | same | 40/45 = 88.9% (95% CI 76.5–95.2), sealed until the rules were frozen. First run, in containers: 6/29. Other authors' attacks: Caldera 22/29, Elastic RTA 28/59, then 91/92 after the agent reported raw sockets | MET |
| (c) median time to detect ≤ 5 min | same | same | 8.7 s (longest 13.4 s) | MET |

Not part of the fit, reported with it: false alarms at MEDIUM or above on 37 of 1,532 benign one-liners
(2.4%, 95% CI 1.8–3.3). Our own limit of 2% is not met (`eval/results/detection-v2.3-20261220/`).

## NFR-VAL-03 Performance on lab hardware

Fit: same harnesses; environment table recorded. Commit: 8fe9158 (kit; no commit names this ID).

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) same harnesses on lab hardware | `scripts/lab/run-all.sh`, `scripts/lab/llm-ladder.sh`, `docs/LAB-SERVER-RUNBOOK.md` | dry run (round 33) | not run on lab hardware | LAB |
| (b) environment table recorded | `run-all.sh` writes the environment record and `SUMMARY.md` | same | laptop tables exist (e.g. `attack-sim-20261218/environment.md`); no lab table | LAB |

## NFR-VAL-04 Usability

Fit: five users complete five core tasks (triage, investigate, request, approve, verify); task
success ≥ 80% and mean SUS ≥ 68. Commits: b21a8c8, 77aaac8.

| Clause | Implementation | Test | Evidence | Verdict |
|---|---|---|---|---|
| (a) five users, five core tasks | real request/approve gate in live mode (`web/console/assets/ui.js`); study kit `eval/usability/usability.py` (prepare/check/score) | `tools/smoke/live-gate.sh` (12/12 in a real browser, throwaway API and DB); `eval/tests/test_usability.py::test_check_reads_each_task_from_the_server` | no participants yet (needs `API_AUTH_REQUIRED=true`) | LAB |
| (b) task success ≥ 80% | `usability.py` scorer (Wilson interval) | `test_usability.py::test_fit_needs_both_thresholds_and_five_people`, `::test_wilson_interval` | not measured | LAB |
| (c) mean SUS ≥ 68 | same | `test_usability.py::test_sus_scoring_matches_brooke` | not measured | LAB |

---

## Discrepancies

Places where the plan or the docs and the raw evidence disagree, or a summary claims more than
the evidence shows.

1. **FR-AIR-03 is reported as checked on k3d, but it was not.** The plan says "FR-SEC-09 +
   FR-AIR-03 on k3d … 11/11 live checks" (`plans/overnight-plan.md:202`; progress log line
   921). The k3d run used an nginx stub in place of the API (`deploy/smoke/k3d-edge-policy.sh:100`).
   Its 401s come from the SSO stub on the operator host (`k3d-edge-policy.sh:105,191-192`).
   No enrolled agent fetched a signed command, and no agent-credential 401 was observed. Only
   the route and the NetworkPolicy were shown, and that is FR-SEC-09.
2. **NFR-QUA-07 is labelled on a drill that did not deploy the chart.** The result line
   "PASS three nodes Ready (NFR-QUA-07)" (`eval/results/k3d-availability-20261218/result.md:4`)
   counts nodes. The drill extracts only the API Deployment and PDB from the rendered chart
   (`deploy/smoke/k3d-availability.sh:61-90`). `make demo` was never run against a cluster.
3. **FR-RSK-04 (a) "both fits met" holds only at the full five-repository budget.**
   `plans/overnight-plan.md:280` says both fits are met. In
   `ml/models/exploit-model-v3h-eval/report.json`, `promoted_by_k` (cumulative) shows cap1 above
   v3 at k = 1: 2.74% vs 2.01% in 2024 (lines 93, 108) and 7.8% vs 5.0% in 2025. At k ≤ 2 in
   2024 the ratio is 2.74/5.03 = 0.54, above one half. The fit says "up to five", and the code
   checks k ≤ 5 only (`ml/poc_robust.py:172-175`). `docs/RISK-VALIDATION.md:622` mentions the
   k = 1 case. The served model is still v3.
4. **FR-INV-06 (b): the ≤ 5% applies to the published verdict, not the model's.** The registry
   shows a raw flip of 41/67 (61%) and a published flip after the guards of 3/67 (4.5%)
   (`services/investigation-orchestrator/orchestrator/injection_registry.json`, first entry).
   The release gate checks only `published_attack == 0`, not the 5% bound
   (`tests/test_injection_registry.py:110`). The deployed mode was measured for llama3.2:3b
   only; qwen2.5:3b has rubric-mode entries only.
5. (Fixed 2026-12-20, `eval/results/d3var-20261220/`.) **FR-DET-03: "every testable rule got at least 3 variants" hides 23 rules.** The sentence in
   `eval/results/d3var-20261218/hybrid/summary.md:3` is true only for "testable" rules. 23 of
   the 186 offered rules are `too-few-variants`. The 9 unproven rules ship in
   `eval/results/d2-20261218/verified.rules` with no marker (e.g. sid 9100600, line 16).
6. **NFR-PERF-08 "flat memory" rests on a first-10 vs last-10 comparison.**
   `docs/BENCHMARKS.md:314` and `plans/overnight-plan.md:16`. In the 1 h soak, NATS grew from
   92 MB in minute 1 to 173 MB in the last minute (`eval/results/loadtest-20261218/soak/soak.log`).
   The run has 58 chunks, fewer than the 90 the pre-set measure in
   `scripts/loadtest/soak_report.py:9-16` needs. The doc explains the plateau, but the 1 h soak
   cannot be judged by the measure now used for the fit.
7. **The load-test TLS note points to a measurement that does not exist.**
   `scripts/loadtest/docker-compose.loadtest.yml:5-6` says TLS cost "is measured separately by
   NFR-SEC-06's checks". No NFR-SEC-06 check measures latency or throughput; they are
   render and unit tests.
8. **Image-bump counts.** `plans/overnight-plan.md:22` says the bumps "clear 105 of 107 gate
   findings". `eval/results/image-bumps-20261218/README.md:40-41` says 104 → 2 for the 9
   third-party images. The other 3 of the 107 were in the console, fixed separately. The
   bumps clear 102 of 104.
9. **Agent unit exposure.** The plan and the progress log say 3.3 (`plans/overnight-plan.md:57`,
   `plans/phase1-progress.md:882`). The stored output is 3.4
   (`agent/packaging/systemd-analyze-security.txt:84`), after e289c2b. Both are ≤ 4.0.
10. **Clock-skew threshold.** Plan item 37 says the default threshold is 120 s
    (`plans/overnight-plan.md:217`). The code uses 60 s (`services/api/app/config.py:174`), as
    the fit requires. The plan text predates the discovery that the item was already done.
11. **FR-INV-05 "committed 64/67, 37/67" are pre-gate counts** (`plans/overnight-plan.md:179`).
    After the escalation-sufficiency gate, 59/67 and 35/67 remain committed
    (derived, not stored: `gate-replay-corpus.md:3-4` gives 64 and 37 committed with 5 and 2 withheld
   by the gate; correction 2026-12-19). "Every claim proven"
    means every claim left after rejected ones are removed (121 rejected for qwen in
    `before-gate/qwen2.5_3b-corpus.md`). Both counts still clear 30%.

## GAPs worth doing on a laptop

Each is small, needs no lab hardware, and closes a GAP above or makes a verdict firmer.

1. ~~**FR-RSK-04 (b2)**: record coverage in `exploit-predict`'s output.~~ Done 2026-12-19
   (`deadline_coverage`, `eval/results/patch-by-coverage-20261219/`): 98.1%, so the verdict
   moved from GAP to NOT MET. Closing it needs a rule for CVEs outside the NVD mirror (for
   example a distro-severity fallback with its own basis), which is an owner decision.
2. **FR-RSK-06 (b)** (done 2026-12-19): add a console test (in the style of `web/console/tests/`) asserting that
   a CVE finding with `exploit_explanation` renders the TreeSHAP panel and not the re-ranker
   `details` block.
3. **FR-RSP-06 (a2)** (done 2026-12-19): in `agent/isolate_lab_test.go`, add the ingest endpoint to `endpoints`.
   While isolated, make one real command poll and one telemetry POST. Save the
   `isolate-lab.sh` output under `eval/results/`.
4. **FR-RSP-08 (a3)** (done 2026-12-19): in the same privileged container, run `user_disable` then `user_enable`
   on a test account and compare its `/etc/shadow` line before and after.
5. **FR-DET-03** (done 2026-12-20; independent PoC traffic is still lab work): give the 23 `too-few-variants` rules more rewrite families, or label them in
   the report as "unproven: too few variants". Write `metadata: robustness unproven` into
   `verified.rules` for unproven rules. Add unit tests for `variants.py` (status thresholds;
   rewrites that leave every literal intact are dropped).
6. **FR-AIR-03** (done 2026-12-19): extend `k3d-edge-policy.sh` to use the real `vyrex-api` image with Postgres
   (as `k3d-availability.sh` already does). Enrol an agent, queue and approve a signed command,
   and fetch it through the agents host. Then call `/v1/` with no credential and expect 401.
7. **NFR-SEC-06 (c)-(e)** (OpenSearch: done 2026-12-20, `k3d-opensearch-tls.sh`): on k3d, run a CNPG cluster with `hostssl` only and connect with
   `PGSSLMODE=verify-full`. Expect plain TCP to be refused. Do the same for OpenSearch with the
   internal CA. (TimescaleDB: done 2026-12-19, `k3d-data-jobs.sh`.)
8. **FR-INV-06 (b)**: assert `published_flip_rate <= 0.05` in
   `test_the_deployed_prompt_and_model_have_a_current_measurement`. Run the evidence-first bench
   for qwen2.5:3b on the native llama.cpp setup.
9. **NFR-VAL-01 (d)** (done 2026-12-19, 48c8899): add NDCG and bootstrap 95% intervals (macro-F1, NDCG, κ) to
   `eval/score_labels.py`. Add a two-labeller + adjudicator mode, and use the fit's 0.6 κ
   threshold. Test on synthetic labels.
10. **FR-SEC-08 (a)** (done: `audit-anchor.yaml` and `vyrex_audit_anchor_stale`; the auditor's key is still needed): add a chart CronJob that writes the daily unsigned checkpoint to the
    anchor staging folder for the auditor to sign. Add a `stale`-anchor alert.
11. **FR-SEC-06 (c)**: add a command (and a startup warning) that lists accounts whose hash is
    below 600,000 iterations, with an option to force a password reset.
12. **NFR-QUA-07**: install the whole chart on a 3-node k3d and run `make demo` against it.
    This may not fit in 8 GB with the demo stack up, so stop the compose stack first.
