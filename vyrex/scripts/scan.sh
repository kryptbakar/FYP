#!/usr/bin/env bash
# Scan a machine or an image for real and hand the result to VYREX.
#
#   scripts/scan.sh image  <image>  --host <machine it runs on>       Trivy: holes, weak settings, secrets
#   scripts/scan.sh folder <path>   --host <machine>                  Trivy on a folder or a mounted disk
#   scripts/scan.sh web    <url> [<url>...] [--host <machine>]        Nuclei against addresses of your own site
#
# Offline: Trivy and Nuclei read the mirrored databases (make mirror-sync) and never update
# themselves. Sign in with VYREX_USER and VYREX_PASSWORD (asked for when not set); VYREX_API is
# the console or the API (default http://localhost:8000).
set -euo pipefail
usage() { sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[ $# -ge 2 ] || usage
kind=$1; shift
host="" targets=()
while [ $# -gt 0 ]; do
  case "$1" in
    --host) [ $# -ge 2 ] || usage; host=$2; shift 2 ;;
    -*) usage ;;
    *) targets+=("$1"); shift ;;
  esac
done
[ ${#targets[@]} -ge 1 ] || usage
API=${VYREX_API:-http://localhost:8000}
TRIVY=${TRIVY_IMAGE:-aquasec/trivy:0.58.0}
NUCLEI=${NUCLEI_IMAGE:-projectdiscovery/nuclei:v3.11.1}
TRIVY_DB=${TRIVY_VOLUME:-vyrex_trivy_cache}
TEMPLATES=${NUCLEI_VOLUME:-vyrex_nuclei_templates}
OUT=$(mktemp -d "${TMPDIR:-/tmp}/vyrex-scan.XXXXXX")
trap 'rm -rf "${OUT:?}"' EXIT

have() { docker volume inspect "$1" >/dev/null 2>&1 || { echo "No $2 here (volume $1). Fetch it once with: make mirror-sync" >&2; exit 1; }; }

case "$kind" in
  image|folder)
    [ -n "$host" ] || { echo "Say which machine this is about: --host <name>" >&2; exit 2; }
    [ ${#targets[@]} -eq 1 ] || usage
    have "$TRIVY_DB" "vulnerability database"
    args=(--format json --quiet --skip-db-update --skip-java-db-update --skip-check-update --offline-scan --scanners "vuln,misconfig,secret")
    if [ "$kind" = image ]; then
      # The image goes in as a file, so the scanner needs neither the network nor Docker's control socket.
      docker save "${targets[0]}" -o "$OUT/image.tar"
      docker run --rm --network none -v "$TRIVY_DB":/root/.cache/trivy -v "$OUT":/scan:ro "$TRIVY" \
        image "${args[@]}" --input /scan/image.tar > "$OUT/report.json"
    else
      folder=$(cd "${targets[0]}" && pwd)
      docker run --rm --network none -v "$TRIVY_DB":/root/.cache/trivy -v "$folder":/scan:ro "$TRIVY" \
        rootfs "${args[@]}" /scan > "$OUT/report.json"
    fi
    # Trivy names the file it was given; the name people know is the image or the folder.
    python3 - "$OUT/report.json" "${targets[0]}" <<'PY'
import json, sys
r = json.load(open(sys.argv[1])); r["ArtifactName"] = sys.argv[2]
json.dump(r, open(sys.argv[1], "w"))
PY
    complete=true ;;
  web)
    have "$TEMPLATES" "set of Nuclei templates"
    printf '%s\n' "${targets[@]}" > "$OUT/targets.txt"
    # shellcheck disable=SC2086 # NUCLEI_ARGS and NUCLEI_NETWORK are options, meant to be split
    docker run --rm ${NUCLEI_NETWORK:+--network "$NUCLEI_NETWORK"} -v "$TEMPLATES":/root/nuclei-templates:ro -v "$OUT":/scan:ro "$NUCLEI" \
      -l /scan/targets.txt -t "${NUCLEI_TEMPLATES:-/root/nuclei-templates}" -jsonl -disable-update-check -no-interactsh \
      -stats -stats-json ${NUCLEI_ARGS:-} > "$OUT/all.txt" 2>&1 || { tail -5 "$OUT/all.txt" >&2; echo "Nuclei stopped before it was done; nothing was handed in." >&2; exit 1; }
    # An empty result means "clean" only if the target answered. Without this, a wrong port or a
    # machine that is off would close every hole found before.
    state=$(python3 - "$OUT/all.txt" "$OUT/report.json" <<'PY'
import json, sys
hits, stats = [], {}
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    try:
        d = json.loads(line)
    except ValueError:
        continue
    if isinstance(d, dict) and d.get("template-id"):
        hits.append(line.strip())
    elif isinstance(d, dict) and "requests" in d:
        stats = d
open(sys.argv[2], "w", encoding="utf-8").write("\n".join(hits))
errors, sent = int(stats.get("errors", 0)), int(stats.get("requests", 0))
print("silent" if not hits and (sent == 0 or errors >= sent) else "partly" if errors else "whole")
PY
)
    if [ "$state" = silent ]; then
      echo "None of the addresses answered, so nothing was scanned and nothing was handed in. Check the address, the port and NUCLEI_NETWORK." >&2; exit 1
    fi
    # Complete only when everything answered and it is about one known machine: an empty result names none.
    if [ "$state" = whole ] && [ -n "$host" ]; then complete=true; else complete=false; fi ;;
  *) usage ;;
esac

if [ -z "${VYREX_USER:-}" ]; then read -rp "VYREX user: " VYREX_USER; fi
if [ -z "${VYREX_PASSWORD:-}" ]; then read -rsp "Password: " VYREX_PASSWORD; echo; fi
export VYREX_USER VYREX_PASSWORD
python3 - "$API" "$OUT/report.json" "$host" "$complete" <<'PY'
import json, os, sys, time, urllib.error, urllib.request
api, path, host, complete = sys.argv[1:]
def call(method, p, body=None, token=None):
    h = {"Content-Type": "application/json", **({"Authorization": "Bearer " + token} if token else {})}
    r = urllib.request.Request(api.rstrip("/") + p, json.dumps(body).encode() if body is not None else None, h, method=method)
    try:
        with urllib.request.urlopen(r, timeout=120) as f:
            return json.load(f)
    except urllib.error.HTTPError as e:
        sys.exit(f"VYREX refused: {e.code} {e.read().decode(errors='replace')[:300]}")
    except OSError as e:
        sys.exit(f"No answer from {api}: {e}")
login = call("POST", "/auth/login", {"username": os.environ["VYREX_USER"], "password": os.environ["VYREX_PASSWORD"]})
if "token" not in login:
    sys.exit("This account needs a second factor: hand the report in through the console (Findings, Hand in a scan).")
report = open(path, encoding="utf-8").read().strip() or "[]"
job = call("POST", "/scans", {"report": report, "asset_id": host or None, "complete": complete == "true"}, login["token"])
for _ in range(120):
    row = next(x for x in call("GET", "/scans", token=login["token"]) if x["id"] == job["id"])
    if row["status"] != "waiting":
        break
    time.sleep(1)
if row["status"] != "done":
    sys.exit(f"The report was handed in but is {row['status']}: {row.get('note') or 'is the enrichment service running?'}")
print(f"{row['found']} findings on {', '.join(row['hosts'] or []) or 'no machine'}, {row['closed']} closed because this scan no longer found them.")
PY
