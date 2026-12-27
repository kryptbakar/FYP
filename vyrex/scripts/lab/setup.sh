#!/usr/bin/env bash
# Everything a fresh Ubuntu server needs before `lab.sh preflight` (docs/LAB-DAY-CHECKLIST.md).
# Run it as your own user; it asks for sudo. Safe to repeat: what is already there is kept.
#
#   bash scripts/lab/lab.sh setup
#   LAB_NTP=time.example.lab bash scripts/lab/lab.sh setup      # the lab's own time server
#
# Docker comes from Docker's own apt repository. The cluster tools are the versions the cluster
# scripts were tested with (2026-12-20) and are checked against the SHA-256 written here.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LAB_HOME="${LAB_HOME:-$HOME/vyrex-lab}"
[ "$(id -u)" != 0 ] || { echo "Run this as your own user, not as root: it calls sudo itself."; exit 2; }
[ -r /etc/os-release ] && . /etc/os-release
[ "${ID:-}" = ubuntu ] && [ "$(uname -m)" = x86_64 ] || {
  echo "This script is for Ubuntu on x86-64; here it is ${PRETTY_NAME:-$(uname -s)} on $(uname -m). Install by hand:"
  echo "  Docker with the compose and buildx plugins, k3d, kubectl, helm, cosign, nftables, chrony, jq, make, htpasswd"
  exit 2; }

echo "==> packages"
sudo apt-get update -q
sudo apt-get install -y -q ca-certificates git make curl jq openssl python3-yaml python3-venv \
  nftables apache2-utils chrony

if ! docker compose version >/dev/null 2>&1; then
  echo "==> Docker Engine"
  sudo install -m 0755 -d /etc/apt/keyrings
  sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  sudo chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
    | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
  sudo apt-get update -q
  sudo apt-get install -y -q docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi

# OpenSearch wants at least 262144 memory maps; Ubuntu 22.04 allows 65530.
if [ "$(sysctl -n vm.max_map_count)" -lt 262144 ]; then
  echo vm.max_map_count=262144 | sudo tee /etc/sysctl.d/60-vyrex-opensearch.conf >/dev/null
  sudo sysctl -q -w vm.max_map_count=262144
fi

RELOGIN=0
if ! id -nG "$USER" | grep -qw docker; then sudo usermod -aG docker "$USER"; RELOGIN=1; fi

echo "==> cluster tools (/usr/local/bin)"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
get() {  # name url sha256
  curl -fsSL --retry 3 -o "$W/$1" "$2"
  echo "$3  $W/$1" | sha256sum -c --quiet - || { echo "$1: the checksum is wrong, not installed"; exit 1; }
}
if ! command -v k3d >/dev/null; then
  get k3d https://github.com/k3d-io/k3d/releases/download/v5.9.0/k3d-linux-amd64 \
    06d8f25bc3a971c4eb29e0ff08429b180402db0f4dec838c9eac427e296800a0
  sudo install -m 0755 "$W/k3d" /usr/local/bin/k3d
fi
if ! command -v kubectl >/dev/null; then
  get kubectl https://dl.k8s.io/release/v1.36.1/bin/linux/amd64/kubectl \
    629d3f410e09bf49b64ae7079f7f0bda1191efed311f7d37fdbab0ad5b0ec2b7
  sudo install -m 0755 "$W/kubectl" /usr/local/bin/kubectl
fi
if ! command -v helm >/dev/null; then
  get helm.tgz https://get.helm.sh/helm-v4.3.3-linux-amd64.tar.gz \
    6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656
  tar -xzf "$W/helm.tgz" -C "$W" linux-amd64/helm
  sudo install -m 0755 "$W/linux-amd64/helm" /usr/local/bin/helm
fi
if ! command -v cosign >/dev/null; then       # same version as COSIGN_IMAGE in tools/airgap/supplychain.sh
  get cosign https://github.com/sigstore/cosign/releases/download/v2.5.0/cosign-linux-amd64 \
    1f6c194dd0891eb345b436bb71ff9f996768355f5e0ce02dde88567029ac2188
  sudo install -m 0755 "$W/cosign" /usr/local/bin/cosign
fi

echo "==> Python for the runner, the load tests and the AI benchmark ($LAB_HOME/venv)"
mkdir -p "$LAB_HOME"
[ -x "$LAB_HOME/venv/bin/python" ] || python3 -m venv "$LAB_HOME/venv"
"$LAB_HOME/venv/bin/pip" install -q --disable-pip-version-check pyyaml pytest \
  -r "$ROOT/services/investigation-orchestrator/requirements.txt"
# Only the machine with the camera needs these, and they want Python 3.12 (Ubuntu 24.04).
"$LAB_HOME/venv/bin/pip" install -q --disable-pip-version-check -r "$ROOT/tools/optical/requirements.txt" \
  || echo "    camera libraries not installed: the step optical-transfer cannot run on this machine"

if [ -n "${LAB_NTP:-}" ]; then
  echo "==> clock: $LAB_NTP"
  echo "server $LAB_NTP iburst prefer" | sudo tee /etc/chrony/sources.d/vyrex-lab.sources >/dev/null
  sudo systemctl restart chrony
fi

echo
[ "$RELOGIN" = 0 ] || echo "Log out and in again once: only then may your user talk to Docker."
echo "Next: bash scripts/lab/lab.sh env, then bash scripts/lab/lab.sh preflight"
