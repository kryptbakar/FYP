#!/usr/bin/env bash
# Puts the VYREX Command Center into the running n8n, with its two local connections.
#
#   bash deploy/n8n/setup.sh            (container vyrex-n8n)
#   bash deploy/n8n/setup.sh my-n8n     (another container)
#
# The connections hold no secret: Mailpit takes mail without a password and Ollama has no login.
# Running it again replaces the canvas with the version in this folder. It stays switched off
# until you publish it in n8n, so nothing runs on a schedule by surprise.
set -euo pipefail
box="${1:-vyrex-n8n}"
here="$(cd "$(dirname "$0")" && pwd)"
docker cp "$here/credentials/local-services.json" "$box:/tmp/vyrex-credentials.json" >/dev/null
docker cp "$here/workflows/00-vyrex-command-center.json" "$box:/tmp/vyrex-command-center.json" >/dev/null
docker exec "$box" n8n import:credentials --input=/tmp/vyrex-credentials.json
docker exec "$box" n8n import:workflow --input=/tmp/vyrex-command-center.json
echo "Open n8n, choose 'VYREX Command Center' and press 'Start Demo Run'. Mail arrives in Mailpit (port 8025)."
