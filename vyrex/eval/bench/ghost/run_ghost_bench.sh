#!/usr/bin/env bash
# Ghost-vulnerability benchmark (innovation A1). One command:
#
#   bash eval/bench/ghost/run_ghost_bench.sh
#
# 1. Starts a Debian 12.0 (release-day) container and installs release-day nginx and OpenSSH
#    from snapshot.debian.org, then starts long-running services: nginx, sshd, a perl
#    listener on :8080 and a plain sleep.
# 2. Upgrades the WHOLE system from today's bookworm + bookworm-security WITHOUT restarting
#    anything (policy-rc.d = 101, as in most containers and as on any host where restarts are
#    deferred). On disk the host is now fully patched.
# 3. Reads it three ways: Trivy and Grype on the upgraded image (offline, pinned DBs), and
#    VYREX's agent runtime collector (`vyrex-agent dump-runtime`) inside the running container.
# 4. eval/ghost_bench.py compares: CVEs the running processes still have that the scanners
#    (correctly, for the files on disk) do not report, and where they sit in forecast #1.
#
# Needs: the VYREX stack running (Postgres with the NVD/distro mirror), the scanner DB
# volumes from eval/bench/run_bench.sh, internet for the apt steps.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
STAMP="${STAMP:-$(date +%Y%m%d)}"
W="$ROOT/eval/results/ghost-$STAMP"
NAME="vyrex-ghost-lab-$STAMP"
BASE="debian:12.0"
SNAP="20230612T000000Z"          # Debian 12.0 was released 2023-06-10
TRIVY=aquasec/trivy:0.58.1
GRYPE=anchore/grype:v0.122.1
mkdir -p "$W"

ARCH="$(docker image inspect "$BASE" --format '{{.Architecture}}')"
echo "== build the agent (linux/$ARCH)"
docker run --rm -v "$ROOT:/src" -w /src/agent -e CGO_ENABLED=0 -e GOARCH="$ARCH" golang:1.26-alpine \
  go build -o "/src/eval/bench/ghost/vyrex-agent-$ARCH" .

echo "== release-day host: $BASE + nginx + openssh-server from snapshot $SNAP"
docker run -d --name "$NAME" "$BASE" sleep infinity >/dev/null
docker exec "$NAME" sh -c "
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d
  printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/$SNAP bookworm main\n' > /etc/apt/sources.list
  mv /etc/apt/sources.list.d/debian.sources /root/debian.sources.orig 2>/dev/null || true
  apt-get -o Acquire::Retries=5 -o Acquire::Check-Valid-Until=false update -qq &&
  DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y -qq --no-install-recommends nginx-light openssh-server >/dev/null
  dpkg-query -W -f='\${Package}\t\${Version}\t\${source:Package}\n'" > "$W/packages-before.tsv"
echo "   $(wc -l < "$W/packages-before.tsv") packages at release-day versions"

echo "== start the services (they load today's libraries: the release-day ones)"
docker exec "$NAME" sh -c 'nginx && mkdir -p /run/sshd && /usr/sbin/sshd'
docker exec -d "$NAME" perl -MIO::Socket::INET -e \
  '$s = IO::Socket::INET->new(LocalPort => 8080, Listen => 5, ReuseAddr => 1) or die; sleep 60 while 1'
sleep 2

echo "== upgrade everything from today's bookworm + security, restarting nothing"
docker exec "$NAME" sh -c "
  printf 'deb http://deb.debian.org/debian bookworm main\ndeb http://deb.debian.org/debian bookworm-updates main\ndeb http://deb.debian.org/debian-security bookworm-security main\n' > /etc/apt/sources.list
  apt-get -o Acquire::Retries=5 update -qq &&
  DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -o Dpkg::Options::=--force-confold upgrade -y -qq >/dev/null
  dpkg-query -W -f='\${Package}\t\${Version}\t\${source:Package}\n'" > "$W/packages.tsv"
docker exec "$NAME" cat /var/log/dpkg.log > "$W/dpkg.log"
echo "   $(grep -c ' upgrade ' "$W/dpkg.log") package upgrades logged"

echo "== VYREX runtime view (agent collector, inside the running host)"
docker cp "$ROOT/eval/bench/ghost/vyrex-agent-$ARCH" "$NAME:/usr/local/bin/vyrex-agent"
docker exec "$NAME" /usr/local/bin/vyrex-agent dump-runtime > "$W/runtime.json"
docker exec "$NAME" ps -eo pid,comm,lstart > "$W/processes.txt"

echo "== scanners on the upgraded host (offline DBs)"
docker commit "$NAME" "vyrex-bench/ghost-lab:$STAMP" >/dev/null
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v vyrex-bench-trivy:/root/.cache "$TRIVY" \
  image --quiet --skip-db-update --scanners vuln --pkg-types os --format json "vyrex-bench/ghost-lab:$STAMP" > "$W/trivy.json"
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v vyrex-bench-grype6:/cache \
  -e GRYPE_DB_CACHE_DIR=/cache -e GRYPE_DB_AUTO_UPDATE=false "$GRYPE" "vyrex-bench/ghost-lab:$STAMP" -o json > "$W/grype.json"

echo "== compare"
PW="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' vyrex-api-1 | sed -n 's/^POSTGRES_PASSWORD=//p')"
FORECAST="$(ls -d "$ROOT"/forecasts/20*/ 2>/dev/null | tail -1)"
docker run --rm --network vyrex_default -e POSTGRES_HOST=postgres -e POSTGRES_PASSWORD="$PW" \
  -v "$ROOT:/repo:ro" -v "$W:/w" --entrypoint python vyrex-enrichment:latest \
  /repo/eval/ghost_bench.py --dir /w --forecast "/repo/forecasts/$(basename "$FORECAST")/ranking.csv.gz"

docker stop -t 2 "$NAME" >/dev/null
echo "lab container $NAME stopped (kept for inspection; image vyrex-bench/ghost-lab:$STAMP)"
