#!/usr/bin/env bash
# D2 pipeline steps, called by the Makefile:
#   run.sh verify <data dir> <stamp>   compile the D3 queue (KEV CVEs with a Nuclei template and no
#                                      enabled ET Open / SigmaHQ rule) and verify every rule
#   run.sh offer  <data dir> <stamp>   offer the verified rules for two-person approval, each with
#                                      its FR-DET-03 verdict (vyrex_robustness) in its metadata
#   run.sh deploy <data dir> <stamp>   write the APPROVED rules into tools/suricata/rules
# <data dir> holds nuclei-templates.tgz and benign/*.pcap (see docs/NUCLEI2SURICATA.md).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
STEP="$1"; DATA="$2"; STAMP="$3"
PG="${PG_CONTAINER:-vyrex-postgres-1}"
cd "$ROOT"

case "$STEP" in
  verify)
    docker build -q -t vyrex-n2s:local tools/nuclei2suricata >/dev/null
    docker exec "$PG" psql -U soc -d soc_central -Atc \
      "SELECT k.cve_id FROM kev k
        WHERE EXISTS (SELECT 1 FROM detection_content d WHERE d.cve_id = k.cve_id AND d.kind = 'scanner')
          AND NOT EXISTS (SELECT 1 FROM detection_content d WHERE d.cve_id = k.cve_id AND d.kind <> 'scanner' AND d.enabled)
        ORDER BY 1" > "$DATA/kev_probe_only.txt"
    docker run --rm -v "$ROOT/tools/nuclei2suricata:/n2s:ro" -v "$DATA:/d" vyrex-n2s:local \
      python -I /n2s/compile.py --templates /d/nuclei-templates.tgz --cve-file /d/kev_probe_only.txt --out /d/compiled.json
    python3 -I tools/nuclei2suricata/harness.py --compiled "$DATA/compiled.json" --templates "$DATA/nuclei-templates.tgz" \
      --run "$DATA/run-$STAMP" --benign "$DATA/benign" --out "eval/results/d2-$STAMP"
    ;;
  offer)
    # FR-DET-03 verdicts: D3_REPORT, else make d3-variants' report for this stamp (hybrid/ is the
    # A/B run whose rules are the recompiled ones in d2-<stamp>). None found: every rule is
    # offered marked vyrex_robustness untested. An A/B report replayed requests built from other
    # rules: D3_PLAN_RULES names them (d3var-20261218/hybrid: eval/results/d2-20261202/verified.rules)
    # so each verdict is re-judged against the offered rule's own literals.
    rob="${D3_REPORT:-}"
    for f in "eval/results/d3var-$STAMP/report.json" "eval/results/d3var-$STAMP/hybrid/report.json"; do
      [ -n "$rob" ] || { [ -f "$f" ] && rob="$f"; }
    done
    if [ -n "$rob" ]; then echo "robustness verdicts from $rob" >&2; else
      echo "WARNING: no variants report for $STAMP (make d3-variants): rules offered as untested" >&2; fi
    python3 -I tools/nuclei2suricata/offer.py --results "eval/results/d2-$STAMP" --compiled "$DATA/compiled.json" \
      ${rob:+--robustness "$rob"} ${D3_PLAN_RULES:+--plan-rules "$D3_PLAN_RULES"} \
      | docker exec -i "$PG" psql -U soc -d soc_central -q
    ;;
  deploy)
    out=tools/suricata/rules/vyrex-generated.rules
    {
      echo "# VYREX generated rules (D2): verified by the harness, approved by two analysts. Written by make; do not edit."
      # a rule offered before verdicts existed has no marker: stamp it untested, never bare
      docker exec "$PG" psql -U soc -d soc_central -Atc "SELECT rule FROM generated_rules WHERE status = 'approved' ORDER BY sid" \
        | python3 -I tools/nuclei2suricata/robustness.py stamp-missing
    } > "$out"
    echo "wrote $(grep -c '^alert' "$out" || true) approved rule(s) to $out"
    weak=$(grep -cE 'vyrex_robustness (unproven|too_few_variants|untestable|untested)' "$out" || true)
    [ "$weak" = 0 ] || echo "NOTE: $weak of them are not shown robust to rewrites (vyrex_robustness in each rule)"
    echo "next: docker compose --profile feeds run --rm feed-sync --feeds detections   (marks them deployed)"
    ;;
  *)
    echo "usage: run.sh verify|offer|deploy <data dir> <stamp>" >&2; exit 2 ;;
esac
