#!/usr/bin/env bash
# D2 demo: replay a recorded probe for a CVE that ET Open has no rule for, and watch the
# VYREX-generated (verified) rule fire.   bash tools/nuclei2suricata/demo.sh [CVE] [results dir]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CVE="${1:-CVE-2026-90436}"
RES="${2:-$(ls -d "$ROOT"/eval/results/d2-2* | tail -1)}"
PCAP="$ROOT/tools/sensors/data/d2-demo-$CVE.pcap"
W="$(mktemp -d)"
grep "reference:cve,${CVE#CVE-};" "$RES/verified.rules" > "$W/demo.rules"
cp "$PCAP" "$W/demo.pcap"
echo "== $CVE: $(grep -c '^alert' "$W/demo.rules") verified generated rule(s); replaying $(basename "$PCAP")"
docker run --rm -v "$W:/r" jasonish/suricata:7.0 -r /r/demo.pcap -S /r/demo.rules -l /r -k none >/dev/null 2>&1
python3 - "$W/eve.json" <<'PY'
import json, sys
hits = [json.loads(l) for l in open(sys.argv[1]) if '"event_type":"alert"' in l]
for e in hits:
    print(f"ALERT sid {e['alert']['signature_id']}: {e['alert']['signature']}  ->  {e['http'].get('http_method')} {e['http'].get('url')}")
print("PASS: the generated rule fired" if hits else "FAIL: no alert")
sys.exit(0 if hits else 1)
PY
