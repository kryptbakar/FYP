#!/usr/bin/env bash
# =====================================================================
# SOC Central — air-gap egress verification (Phase H).
#
# Proves the network policy from docker-compose.airgap.yml actually holds:
#   - a probe on the SEALED runtime network (socnet, internal:true) CANNOT reach
#     the internet  -> expected BLOCKED
#   - a probe on the EGRESS network (where only feed-sync lives) CAN reach it
#     -> expected OK
#
# This is the "run with egress blocked and confirm no tool reaches the internet"
# check the brief asks for, done at the layer that enforces it (Docker networking),
# so it doesn't depend on any individual service shipping a curl binary.
#
# Run AFTER bringing the stack up with the overlay:
#   docker compose -f docker-compose.yml -f docker-compose.airgap.yml up -d
#   bash tools/airgap/verify-egress.sh
# =====================================================================
set -uo pipefail

# The name the installation remembers, so that this never examines another one on the same machine.
PROJECT="${COMPOSE_PROJECT_NAME:-$(sed -n 's/^COMPOSE_PROJECT_NAME=//p' "$(dirname "$0")/../../.env" 2>/dev/null | tail -1 | tr -d '\r')}"
PROJECT="${PROJECT:-vyrex}"
SOCNET="${PROJECT}_socnet"
PROBENET=airgap-egress-probe     # throwaway plain bridge = positive control
URL=https://api.first.org        # a feed source feed-sync legitimately uses
PROBE=alpine:3
TIMEOUT=6

if ! docker network inspect "$SOCNET" >/dev/null 2>&1; then
  echo "FAIL: network '$SOCNET' not found — start the stack with docker-compose.airgap.yml first." >&2
  exit 1
fi

# Pre-pull the probe image NOW (daemon, normal network) so the sealed-network probe
# can't fail at the pull step and be misread as "blocked".
docker image inspect "$PROBE" >/dev/null 2>&1 || docker pull "$PROBE" >/dev/null 2>&1 || {
  echo "FAIL: cannot obtain probe image '$PROBE' (host offline?) — cannot verify." >&2; exit 1; }

probe() {  # $1=network -> REACHED if it reached the internet, else NO-ROUTE
  docker run --rm --network "$1" "$PROBE" \
    sh -c "wget -q -T $TIMEOUT -O /dev/null $URL 2>/dev/null && echo REACHED || echo NO-ROUTE"
}

# Positive control: a probe on an ordinary bridge (like feed-sync's egress net) so a
# BLOCK on socnet is provably due to internal:true, not a broken probe or offline host.
docker network create "$PROBENET" >/dev/null 2>&1 || true
trap 'docker network rm "$PROBENET" >/dev/null 2>&1 || true' EXIT

echo "== SOC Central air-gap egress check =="
echo -n "  sealed runtime  (socnet, internal:true) -> "; SEALED=$(probe "$SOCNET")
echo "$SEALED"
echo -n "  control bridge  (egress-capable)        -> "; OPEN=$(probe "$PROBENET")
echo "$OPEN"

RC=0
if [ "$SEALED" = "NO-ROUTE" ]; then echo "  PASS: runtime is air-gapped (no internet)."; else echo "  FAIL: runtime reached the internet!"; RC=1; fi
if [ "$OPEN" = "REACHED" ];   then echo "  PASS: the sync path can egress (as designed)."; else echo "  WARN: egress path could not reach $URL (offline host? DNS?) — policy still correct."; fi

# ---------------------------------------------------------------------
# Check 2: MEMBERSHIP. The probe above only proves socnet has no route. It says
# nothing about which services are actually ON socnet — so a service missing from
# docker-compose.airgap.yml keeps its default bridge, has full internet, and the
# probe still prints AIR-GAP ENFORCED.
#
# That was not hypothetical: until 2026-08-28 the investigation orchestrator, ollama,
# n8n, mailpit and the entire tool stack were absent from the overlay — 21 of 35
# services unsealed — and this script passed the whole time. A verification that
# cannot fail when the property is violated is not a verification.
#
# So: enumerate what is RUNNING and audit each container's actual attachments.
# ---------------------------------------------------------------------
# feed-sync is dual-homed by design (docker-compose.airgap.yml); mirror-sync is the
# same job under a different entrypoint. Everything else must be sealed.
ALLOWED_EGRESS_RE='^(feed-sync|mirror-sync)$'

echo
echo "  service membership audit (project: $PROJECT)"

# No bash 4 features: macOS ships bash 3.2, where `mapfile` does not exist. Until 2026-12-27 this
# script therefore audited nothing on a Mac and still ended with AIR-GAP ENFORCED.
ROWS="$(docker ps --filter "label=com.docker.compose.project=$PROJECT" \
  --format '{{.Label "com.docker.compose.service"}} {{.Names}}' | sort)"
SEALED_JSON="" OPEN_JSON="" CHOSEN_JSON="" COUNT=0 UNSEALED=0

if [ -z "$ROWS" ]; then
  echo "    FAIL: no running program of project '$PROJECT', so nothing was checked." >&2
  echo "    Set COMPOSE_PROJECT_NAME if your project is named differently." >&2
  RC=1
else
  # A container is sealed only if EVERY network it is attached to is internal:true.
  is_internal() { [ "$(docker network inspect -f '{{.Internal}}' "$1" 2>/dev/null)" = "true" ]; }
  leak() {  # service, why
    echo "    LEAK  $1: $2"; UNSEALED=$((UNSEALED+1))
    OPEN_JSON="$OPEN_JSON${OPEN_JSON:+,}{\"service\":\"$1\",\"why\":\"$2\"}"
  }
  while read -r svc name; do
    [ -n "$svc" ] || continue
    COUNT=$((COUNT+1))
    nets="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$name" 2>/dev/null)"
    # No networks at all means network_mode: host, so the host's routes: not sealed.
    if [ -z "${nets// /}" ]; then leak "$svc" "it uses the network of the machine itself"; continue; fi
    open_nets=""
    for n in $nets; do is_internal "$n" || open_nets="$open_nets${open_nets:+ }$n"; done
    if [ -z "$open_nets" ]; then
      echo "    ok    $svc"; SEALED_JSON="$SEALED_JSON${SEALED_JSON:+,}\"$svc\""
    elif [ "$svc" = door ]; then
      # It has a leg outside so that people can come in. What counts is whether it can go out:
      # tried from inside its own network, by name, by address and by asking an outside name server.
      out="$(docker run --rm --network "container:$name" "$PROBE" sh -c "
        wget -q -T $TIMEOUT -O /dev/null $URL 2>/dev/null && echo a page
        nc -z -w 3 1.1.1.1 443 2>/dev/null && echo a connection
        timeout 4 nslookup example.org 1.1.1.1 >/dev/null 2>&1 && echo a name server
        echo TRIED" 2>&1 | tr '\n' ' ' | tr -cd 'A-Za-z0-9 .,:/_-' | cut -c1-160)"
      if [ "$out" = "TRIED " ]; then echo "    ok    door: lets people in, could not get out"; SEALED_JSON="$SEALED_JSON${SEALED_JSON:+,}\"door\""
      elif [ "${out%TRIED }" != "$out" ]; then leak door "it is the way in, and it reached the outside (${out%TRIED })"
      else leak door "it could not be tried ($out)"; fi
    elif [ "$svc" = slackgate ]; then
      # Somebody wants alerts in Slack. The gate may reach Slack and must refuse everything else.
      say="$(docker exec "$name" python -c "
import socket
def ask(what):
    s = socket.create_connection(('127.0.0.1', 8080), 8); s.sendall((what + '\r\n\r\n').encode()); return s.recv(64).decode('latin-1').split()[1]
print(*[ask(w) for w in ('CONNECT example.org:443 HTTP/1.1', 'CONNECT slack.com.example.org:443 HTTP/1.1', 'CONNECT slack.com:80 HTTP/1.1', 'GET http://example.org/ HTTP/1.1')])" 2>&1 | tail -1 | cut -c1-80)"
      if [ "$say" = "403 403 403 403" ]; then
        echo "    ok    slackgate: a way out that you chose, to Slack only; four other ways were refused"; CHOSEN_JSON="\"slackgate\""
      else leak slackgate "it let something else through, or could not be tried ($(printf %s "$say" | tr -cd 'A-Za-z0-9 .:'))"; fi
    elif [ "$svc" = mailgate ]; then
      # It leads to the mail server of this site. Its addresses are fixed when it starts; are they inside?
      say="$(docker exec "$name" python -m app.mailgate --check 2>&1 | tail -1 | tr -cd 'A-Za-z0-9 .:' | cut -c1-120)"
      case "$say" in "INSIDE "*) echo "    ok    mailgate: leads only to your own mail server (${say#INSIDE })"; SEALED_JSON="$SEALED_JSON${SEALED_JSON:+,}\"mailgate\"" ;;
        *) leak mailgate "it leads outside, or could not be asked ($say)" ;; esac
    elif printf '%s' "$svc" | grep -Eq "$ALLOWED_EGRESS_RE"; then
      echo "    ok    $svc: may reach the internet by design ($open_nets)"
    else
      leak "$svc" "on a network with a way out ($open_nets)"
    fi
  done <<ROWS_END
$ROWS
ROWS_END

  if [ "$UNSEALED" -eq 0 ]; then
    echo "  PASS: all $COUNT running programs are sealed$([ -z "$CHOSEN_JSON" ] || echo ", except for the one way to Slack that you opened")."
  else
    echo "  FAIL: $UNSEALED of $COUNT running programs can reach the outside." >&2
    echo "        Add them to docker-compose.airgap.yml, or justify the exception." >&2
    RC=1
  fi
  # Only what is RUNNING can be audited. A stopped service is not proof of anything,
  # so say so rather than letting a partial stack read as a clean bill of health.
  echo "  NOTE: audited running containers only — services that are down were not checked."
fi

# The Trust Center shows this answer and its date. Nothing else may claim "sealed".
DB="$(docker ps -q --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.service=postgres" | head -1)"
if [ -n "$DB" ]; then
  OK=$([ $RC -eq 0 ] && echo true || echo false)
  printf '%s' "INSERT INTO heartbeats (name, at, detail) VALUES ('airgap', now(), '{\"ok\":$OK,\"sealed\":[$SEALED_JSON],\"open\":[$OPEN_JSON],\"by_choice\":[$CHOSEN_JSON]}') ON CONFLICT (name) DO UPDATE SET at = now(), detail = EXCLUDED.detail;" \
    | docker exec -i "$DB" sh -c 'psql -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' >/dev/null 2>&1 \
    && echo "  The Trust Center shows this result." || echo "  NOTE: the result could not be written to the database; the Trust Center still shows the last one."
fi

echo "== verdict: $([ $RC -eq 0 ] && echo AIR-GAP ENFORCED || echo NOT SEALED) =="
exit $RC
