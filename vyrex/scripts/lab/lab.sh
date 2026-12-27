#!/usr/bin/env bash
# The one command for the lab server. docs/LAB-DAY-CHECKLIST.md walks through the whole day.
#   lab.sh setup       install what a fresh Ubuntu server needs (setup.sh)
#   lab.sh env         write .env with fresh random passwords (never overwrites one)
#   lab.sh preflight   is this machine ready? every problem comes with its fix
# and plan, run, status, report, stop, check: `lab.sh --help`.
set -euo pipefail
cd "$(dirname "$0")/../.."
VENV="${LAB_HOME:-$HOME/vyrex-lab}/venv/bin/python"          # made by setup
PY="${LAB_PYTHON:-$([ -x "$VENV" ] && echo "$VENV" || echo python3)}"
case "${1:-}" in
  setup) exec bash scripts/lab/setup.sh ;;
  env) exec "$PY" scripts/lab/make_env.py ;;
esac
exec "$PY" scripts/lab/lab.py "$@"
