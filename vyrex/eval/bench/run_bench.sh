#!/usr/bin/env bash
# Reproduce the matcher benchmark: VYREX vs Trivy vs Grype on the same four images.
#
#   bash eval/bench/run_bench.sh <work dir>
#
# Needs: the stack up (Postgres with the feed mirror: distro verdicts + NVD), Docker with
# internet access for the image builds and the scanners' own vulnerability databases.
# Images: Debian 12 and Ubuntu 22.04, each fully updated with a fixed set of common packages,
# and each distro's untouched release-day image. Scanner versions are pinned.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
W="${1:?usage: run_bench.sh <work dir>}"; mkdir -p "$W"
TAG="${BENCH_TAG:-$(date -u +%Y%m%d)}"
TRIVY=aquasec/trivy:0.58.1
# Grype >= 0.88 reads the schema-v6 DB; v5 DBs stopped updating in March 2026.
GRYPE=anchore/grype:v0.122.1
PK="openssh-client openssh-server curl sudo libxml2 sqlite3 libgnutls30 libexpat1 libkrb5-3 tar ncurses-bin perl systemd xz-utils libpam0g"

build() {  # $1 base image, $2 tag stem
  printf 'FROM %s\nENV DEBIAN_FRONTEND=noninteractive\nRUN apt-get update -qq && apt-get -y -qq upgrade && apt-get -y -qq install --no-install-recommends %s\n' \
    "$1" "$PK" > "$W/Dockerfile.$2"
  docker build -q -t "vyrex-bench/$2-updated:$TAG" -f "$W/Dockerfile.$2" "$W" >/dev/null
}
build debian:bookworm debian-bookworm
build ubuntu:22.04 ubuntu-22-04
docker pull -q debian:12.0 >/dev/null
docker pull -q ubuntu:jammy-20220428 >/dev/null

cat > "$W/images.json" <<EOF
{"debian12-updated":      {"image": "vyrex-bench/debian-bookworm-updated:$TAG", "distro": "debian", "release": "bookworm"},
 "ubuntu2204-updated":    {"image": "vyrex-bench/ubuntu-22-04-updated:$TAG",   "distro": "ubuntu", "release": "jammy"},
 "debian12.0-release-day": {"image": "debian:12.0",                              "distro": "debian", "release": "bookworm"},
 "ubuntu2204-release-day": {"image": "ubuntu:jammy-20220428",                    "distro": "ubuntu", "release": "jammy"}}
EOF

# Each scanner's database is fetched ONCE, so all four images are scanned against the same
# snapshot. Trivy: the AWS mirror (GitHub's registry reset connections from the test site).
docker run --rm -v vyrex-bench-trivy:/root/.cache "$TRIVY" image --download-db-only \
  --db-repository public.ecr.aws/aquasecurity/trivy-db:2 --no-progress
docker run --rm -v vyrex-bench-grype6:/cache -e GRYPE_DB_CACHE_DIR=/cache "$GRYPE" db update

python3 - "$W/images.json" <<'PY' | while read -r name image; do
import json, sys
for k, v in json.load(open(sys.argv[1])).items():
    print(k, v["image"])
PY
  docker run --rm --entrypoint dpkg-query "$image" \
    -W -f='${Package}\t${Version}\t${source:Package}\t${source:Version}\n' > "$W/$name.tsv"
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v vyrex-bench-trivy:/root/.cache "$TRIVY" \
    image --quiet --skip-db-update --scanners vuln --pkg-types os --format json "$image" > "$W/$name.trivy.json"
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v vyrex-bench-grype6:/cache \
    -e GRYPE_DB_CACHE_DIR=/cache -e GRYPE_DB_AUTO_UPDATE=false "$GRYPE" "$image" -o json > "$W/$name.grype.json"
  echo "scanned $name ($(wc -l < "$W/$name.tsv") packages)"
done

PW="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' vyrex-api-1 | sed -n 's/^POSTGRES_PASSWORD=//p')"
docker run --rm --network vyrex_default -e POSTGRES_HOST=postgres -e POSTGRES_PASSWORD="$PW" \
  -v "$ROOT:/repo:ro" -v "$W:/w" --entrypoint python vyrex-enrichment:latest \
  /repo/eval/bench_matcher.py --dir /w --out /w/report.json
