#!/usr/bin/env bash
# Put VYREX into the SOC's Slack channel. Asks for the two tokens and the channel, tries them, keeps
# them in .env and restarts the API. The app itself is made once at api.slack.com: docs/SLACK.md.
#
#   bash scripts/slack-connect.sh          ask, try, keep, restart
#   bash scripts/slack-connect.sh --off    take the tokens out again: VYREX leaves the channel
#
# The tokens are not shown while you paste them, not printed, and not passed on a command line.
set -euo pipefail
cd "$(dirname "$0")/.."
ENVF="${ENV_FILE:-.env}"; [ -f "$ENVF" ] || { echo "There is no $ENVF yet: make env" >&2; exit 1; }
read -r -a DC <<< "${COMPOSE:-docker compose}"
of() { sed -n "s/^$1=//p" "$ENVF" | tail -1 | tr -d '\r'; }
keep() {   # NAME value ...: replaces these lines, keeps the file's own permissions
  local tmp names=""; tmp="$(mktemp "$ENVF.XXXXXX")"; chmod 600 "$tmp"
  local i; for ((i = 1; i <= $#; i += 2)); do names="$names${names:+\\|}${!i}"; done
  grep -v "^\($names\)=" "$ENVF" > "$tmp" || true
  while [ $# -gt 0 ]; do printf '%s=%s\n' "$1" "$2" >> "$tmp"; shift 2; done
  cat "$tmp" > "$ENVF"; rm -f "${tmp:?}"
}
# A sealed site needs the one guarded way out; any other site keeps the files it uses.
files() { of COMPOSE_FILE; }
GATE=docker-compose.airgap.slack.yml

if [ "${1:-}" = --off ]; then
  keep SLACK_BOT_TOKEN "" SLACK_APP_TOKEN "" SLACK_CHANNEL ""
  if files | grep -q "$GATE"; then "${DC[@]}" rm -sf slackgate >/dev/null; keep COMPOSE_FILE "$(files | sed "s/:$GATE//")"; fi
  "${DC[@]}" up -d api
  echo "VYREX no longer writes in Slack. To remove the app too: api.slack.com/apps, VYREX, Delete App."; exit 0
fi

ask() {   # variable, question, what it starts with, may be empty
  local v=""
  while :; do
    read -r -s -p "$2: " v || { echo; exit 1; }; echo
    v="$(printf %s "$v" | tr -d '[:space:]')"
    if [ -z "$v" ] && [ "${4:-}" = empty ]; then break; fi
    case "$v" in "$3"*) printf %s "$v" | LC_ALL=C grep -qv '[^A-Za-z0-9-]' && break ;; esac
    echo "  That does not look right: it starts with $3" >&2
  done
  printf -v "$1" %s "$v"
}
bot="" app=""
echo "Slack is a service on the internet. After this, VYREX sends its alerts there (what exactly: docs/SLACK.md)."
ask bot "Bot User OAuth Token (xoxb-...)" xoxb-
ask app "App-Level Token (xapp-..., empty: VYREX only writes and does not listen)" xapp- empty
read -r -p "Channel ID (starts with C, at the bottom of the channel's details) [$(of SLACK_CHANNEL)]: " channel
channel="${channel:-$(of SLACK_CHANNEL)}"
printf %s "$channel" | grep -Eq '^(#[A-Za-z0-9_-]{1,80}|[CG][A-Z0-9]{6,})$' || { echo "That is not a channel: C0123456789 or #soc-alerts" >&2; exit 1; }
read -r -p "Name machines, people and weaknesses in Slack? yes = full messages, no = only that there is an alert [yes]: " full
case "$full" in ""|y|Y|yes|YES|Yes) details=full ;; n|N|no|NO|No) details=short ;; *) echo "yes or no" >&2; exit 1 ;; esac
url="$(of CONSOLE_URL)"
read -r -p "Address people open VYREX with, for the links in messages [${url:-none}]: " u; url="${u:-$url}"

keep SLACK_BOT_TOKEN "$bot" SLACK_APP_TOKEN "$app" SLACK_CHANNEL "$channel" SLACK_DETAILS "$details" CONSOLE_URL "$url"
echo "Kept in $ENVF."
if files | grep -q airgap && ! files | grep -q "$GATE"; then
  keep COMPOSE_FILE "$(files):$GATE"
  echo "This site is sealed. One guarded way out is opened, to slack.com only ($GATE)."
fi
# Beside the source the image may be older than these files.
build=(); [ ! -f services/api/Dockerfile ] || [ "${NO_BUILD:-}" = 1 ] || build=(--build)
if files | grep -q "$GATE"; then "${DC[@]}" up -d ${build[@]+"${build[@]}"} slackgate api; else "${DC[@]}" up -d ${build[@]+"${build[@]}"} api; fi

echo "Trying it ..."
for _ in $(seq 40); do "${DC[@]}" exec -T api python -c 'import urllib.request as u; u.urlopen("http://127.0.0.1:8000/health", timeout=3)' >/dev/null 2>&1 && ok=1 && break; sleep 2; done
[ "${ok:-}" = 1 ] || { echo "The API did not start: docker compose logs api" >&2; exit 1; }
"${DC[@]}" exec -T api python -m app.slack
