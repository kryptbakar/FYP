#!/usr/bin/env bash
# Copy everything VYREX needs to RUN from its images, and nothing else, into a folder.
#   bash tools/airgap/run-files.sh <folder>
#
# The bundle used to carry the compose files alone. They mount the broker's settings, the detection
# rules, the dashboards and the canvas from beside them, and the certificates come from a script, so
# on a machine without the repository the installation could not start (found 2026-12-27).
# tools/airgap/tests/test_run_files.py fails when a compose file mounts something this leaves out.
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT="${1:?which folder?}"
RUN_FILES=(docker-compose.yml docker-compose.tools.yml docker-compose.n8n.yml
           docker-compose.airgap.yml docker-compose.airgap.tools.yml docker-compose.airgap.n8n.yml
           docker-compose.observability.yml docker-compose.airgap.observability.yml observability docker-compose.airgap.slack.yml docker-compose.airgap.mail.yml
           Makefile .env.example deploy/nats deploy/n8n deploy/door grafana anchors
           services/intel-enricher/rules tools/suricata/rules tools/sensors/data tools/airgap scripts)
mkdir -p "$OUT"
tar -cf - --exclude '__pycache__' --exclude '*.pyc' --exclude 'checkpoint-*' "${RUN_FILES[@]}" | tar -xf - -C "$OUT"
