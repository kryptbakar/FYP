#!/usr/bin/env bash
# Second, UNSEEN benchmark set: Debian 13 and Ubuntu 24.04 (the round-11 rules were tuned on 12 / 22.04).
set -u
cd "$(dirname "$0")"
PK="openssh-client openssh-server curl sudo sqlite3 tar perl systemd xz-utils gnutls-bin libxml2-utils libpam-modules"
for pair in "debian:trixie debian-trixie" "ubuntu:24.04 ubuntu-24-04"; do
  base=${pair% *}; stem=${pair#* }
  printf 'FROM %s\nENV DEBIAN_FRONTEND=noninteractive\nRUN apt-get update -qq && apt-get -y -qq upgrade && apt-get -y -qq install --no-install-recommends %s\n' "$base" "$PK" > Dockerfile.$stem
  docker build --platform linux/arm64 -q -t vyrex-bench/$stem-updated:20261130 -f Dockerfile.$stem . >/dev/null && echo "built $stem"
done
docker pull -q --platform linux/arm64 debian:13.0 >/dev/null; docker pull -q --platform linux/arm64 ubuntu:noble-20240423 >/dev/null
cat > images.json <<J
{"debian13-updated":       {"image": "vyrex-bench/debian-trixie-updated:20261130", "distro": "debian", "release": "trixie"},
 "ubuntu2404-updated":     {"image": "vyrex-bench/ubuntu-24-04-updated:20261130",  "distro": "ubuntu", "release": "noble"},
 "debian13.0-release-day": {"image": "debian:13.0",                                "distro": "debian", "release": "trixie"},
 "ubuntu2404-release-day": {"image": "ubuntu:noble-20240423",                      "distro": "ubuntu", "release": "noble"}}
J
while read -r name image; do
  docker run --rm --platform linux/arm64 --entrypoint dpkg-query "$image" -W -f='${Package}\t${Version}\t${source:Package}\t${source:Version}\n' > "$name.tsv"
  docker run --rm --platform linux/arm64 -v /var/run/docker.sock:/var/run/docker.sock -v vyrex-bench-trivy:/root/.cache \
    aquasec/trivy:0.58.1 image --quiet --skip-db-update --scanners vuln --pkg-types os --format json "$image" > "$name.trivy.json" 2> "$name.trivy.err"
  t=$?
  docker run --rm --platform linux/arm64 -v /var/run/docker.sock:/var/run/docker.sock -v vyrex-bench-grype6:/cache \
    -e GRYPE_DB_CACHE_DIR=/cache -e GRYPE_DB_AUTO_UPDATE=false anchore/grype:v0.122.1 "$image" -o json > "$name.grype.json" 2> "$name.grype.err"
  echo "scanned $name pkgs=$(wc -l < "$name.tsv") trivy_exit=$t grype_exit=$?"
done <<L
debian13-updated vyrex-bench/debian-trixie-updated:20261130
ubuntu2404-updated vyrex-bench/ubuntu-24-04-updated:20261130
debian13.0-release-day debian:13.0
ubuntu2404-release-day ubuntu:noble-20240423
L
echo "bench2 done"
