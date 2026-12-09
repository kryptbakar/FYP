#!/usr/bin/env bash
# D2 pipeline steps, called by the Makefile:
#   run.sh verify <data dir> <stamp>   compile the D3 queue (KEV CVEs with a Nuclei template and no
#                                      enabled ET Open / SigmaHQ rule) and verify every rule
#   run.sh offer  <data dir> <stamp>   offer the verified rules for two-person approval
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
    python3 -I tools/nuclei2suricata/offer.py --results "eval/results/d2-$STAMP" --compiled "$DATA/compiled.json" \
      | docker exec -i "$PG" psql -U soc -d soc_central -q
    ;;
  deploy)
    out=tools/suricata/rules/vyrex-generated.rules
    {
      echo "# VYREX generated rules (D2): verified by the harness, approved by two analysts. Written by make; do not edit."
      docker exec "$PG" psql -U soc -d soc_central -Atc "SELECT rule FROM generated_rules WHERE status = 'approved' ORDER BY sid"
    } > "$out"
    echo "wrote $(grep -c '^alert' "$out" || true) approved rule(s) to $out"
    echo "next: docker compose --profile feeds run --rm feed-sync --feeds detections   (marks them deployed)"
    ;;
  *)
    echo "usage: run.sh verify|offer|deploy <data dir> <stamp>" >&2; exit 2 ;;
esac
