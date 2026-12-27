#!/usr/bin/env bash
# Bring a backup made with `make backup` back.
#
#   make restore FROM=<folder> CHECK=1     only try it: into a throwaway database next to the real one,
#                                          compare every table, remove it. Changes nothing.
#   make restore FROM=<folder>             into an empty installation
#   make restore FROM=<folder> REPLACE=1   into one that has data. THAT DATA IS DELETED.
#   make restore FROM=<folder> KEYS=1      only take the settings and keys out, into restored-keys/
#
# On a new machine: put VYREX there, run KEYS=1 first, move .env and certs/ to their places, start the
# databases (docker compose up -d postgres timescaledb), then restore. With other keys the logs
# cannot be verified and second factors do not work.
set -euo pipefail
cd "$(dirname "$0")/.."
PROJECT="${COMPOSE_PROJECT_NAME:-vyrex}"
ENVF="${ENV_FILE:-.env}"
. scripts/lib/backup-common.sh

FROM="${FROM:-${1:-}}"
[ -n "$FROM" ] && [ -f "$FROM/list.enc" ] || die "Say which backup: make restore FROM=<folder>. '$FROM' is not one."
need_openssl
passphrase old
W="$(mktemp -d)"; chmod 700 "$W"; TMPDB=""
trap 'rm -rf "${W:?}"; [ -z "$TMPDB" ] || docker exec "$DB" sh -c "psql -q -U \"\$POSTGRES_USER\" -d postgres -c \"DROP DATABASE IF EXISTS $TMPDB WITH (FORCE)\"" >/dev/null 2>&1' EXIT

unseal < "$FROM/list.enc" > "$W/list" 2>/dev/null && [ "$(head -1 "$W/list")" = "vyrex-backup 1" ] || die "This passphrase does not open it."
echo "A backup of '$(sed -n 's/^project //p' "$W/list")' from $(sed -n 's/^made //p' "$W/list")."
while read -r _ sum file; do
  [ -f "$FROM/$file" ] && [ "$(sha256 "$FROM/$file")" = "$sum" ] || die "$file is damaged or was changed. Use another backup."
done < <(grep '^sum ' "$W/list")
echo "All files are as they were written."

if [ "${KEYS:-}" = 1 ]; then
  [ ! -e restored-keys ] || die "restored-keys/ exists already. Look at it and move it away first."
  (umask 077; mkdir restored-keys; unseal < "$FROM/keys.tar.enc" | tar -xf - -C restored-keys)
  echo "The settings and keys are in restored-keys/. Move them to their places and remove the folder."
  exit 0
fi

DB="$(container postgres)"; [ -n "$DB" ] || die "The database is not running: docker compose up -d postgres"
sql() { docker exec -i "$DB" sh -c "psql -qAt -v ON_ERROR_STOP=1 -U \"\$POSTGRES_USER\" -d \"${1:-\$POSTGRES_DB}\""; }
grep '^table \|^chain ' "$W/list" > "$W/want"

fill() {  # database: put the copy in and compare every table
  unseal < "$FROM/main.dump.enc" | docker exec -i "$DB" sh -c "pg_restore --no-owner -U \"\$POSTGRES_USER\" -d \"$1\"" 2> "$W/err" || true
  sql "$1" < scripts/lib/count-main.sql > "$W/got"
  if ! diff "$W/want" "$W/got" > "$W/diff"; then
    echo "NOT the same as when it was saved ('<' then, '>' now):" >&2; head -20 "$W/diff" >&2; grep -m5 'error:' "$W/err" >&2 || true
    return 1
  fi
  echo "All $(grep -c '^table ' "$W/want") tables have the rows they had, $(awk '/^table /{n+=$3} END{print n}' "$W/want") in total, and both logs end with the same record."
  # A missing role shows here: the tables are complete and one service would be locked out.
  grep 'error:' "$W/err" | sort -u | head -5 | sed 's/^/  note: /' || true
}

if [ "${CHECK:-}" = 1 ]; then
  TMPDB="vyrex_restore_check"
  echo "DROP DATABASE IF EXISTS $TMPDB WITH (FORCE);" | sql postgres 2>/dev/null
  echo "CREATE DATABASE $TMPDB;" | sql postgres
  fill "$TMPDB" || exit 1
  echo "This backup can be brought back. Nothing was changed."
  exit 0
fi

MAIN="$(docker exec "$DB" sh -c 'printf %s "$POSTGRES_DB"')"
HERE="$(echo "SELECT CASE WHEN to_regclass('public.findings') IS NULL THEN 0 ELSE (xpath('/row/c/text()', query_to_xml('SELECT (SELECT count(*) FROM findings) + (SELECT count(*) FROM incidents) AS c', false, true, '')))[1]::text::int END" | sql 2>/dev/null || echo unknown)"
if [ "$HERE" != 0 ] && [ "${REPLACE:-}" != 1 ]; then
  die "This installation has data ($HERE findings and cases). Restoring deletes it: add REPLACE=1 if you mean that, and make a backup of it first."
fi

echo "Stopping the programs that use the database ..."
RUNNING="$(docker ps --filter "label=com.docker.compose.project=$PROJECT" --format '{{.Label "com.docker.compose.service"}} {{.Names}}' | grep -vE '^(postgres|timescaledb|nats|opensearch|console|mailpit) ' | cut -d' ' -f2 || true)"
[ -z "$RUNNING" ] || docker stop -t 15 $RUNNING >/dev/null
echo "Putting the copy in ..."
echo "DROP DATABASE IF EXISTS \"$MAIN\" WITH (FORCE);" | sql postgres
echo "CREATE DATABASE \"$MAIN\";" | sql postgres
OK=1; fill "$MAIN" || OK=0
# The copy was taken before its own backup was noted, so VYREX would say that none was ever made.
printf "INSERT INTO heartbeats (name, at, detail) VALUES ('backup', '%s', '{\"restored\": true}') ON CONFLICT (name) DO UPDATE SET at = EXCLUDED.at, detail = EXCLUDED.detail;" "$(sed -n 's/^made //p' "$W/list")" | sql >/dev/null 2>&1 || true

if [ -f "$FROM/events.dump.enc" ]; then
  TS="$(container timescaledb)"; [ -n "$TS" ] || die "The event store is not running, so the raw events were not brought back."
  tsql() { docker exec -i "$TS" sh -c "psql -qAt -v ON_ERROR_STOP=1 -U \"\$POSTGRES_USER\" -d \"${1:-\$POSTGRES_DB}\""; }
  TSDB="$(docker exec "$TS" sh -c 'printf %s "$POSTGRES_DB"')"
  printf 'DROP DATABASE IF EXISTS "%s" WITH (FORCE);\n' "$TSDB" | tsql postgres 2>/dev/null
  printf 'CREATE DATABASE "%s";\n' "$TSDB" | tsql postgres
  echo "CREATE EXTENSION IF NOT EXISTS timescaledb; SELECT timescaledb_pre_restore();" | tsql >/dev/null 2>&1
  unseal < "$FROM/events.dump.enc" | docker exec -i "$TS" sh -c 'pg_restore --no-owner -U "$POSTGRES_USER" -d "$POSTGRES_DB"' 2> "$W/err" || true
  echo "SELECT timescaledb_post_restore();" | tsql >/dev/null
  want="$(sed -n 's/^events //p' "$W/list")"; got="$(echo "SELECT count(*) FROM telemetry_raw" | tsql)"
  # The events were counted a moment after the copy, so a few may have come in between.
  if [ "$got" -le "$want" ] && [ "$got" -ge $((want - want / 100 - 1000)) ]; then echo "$got raw events are back."; else echo "Raw events: $got came back, $want were there." >&2; OK=0; fi
fi

[ -z "$RUNNING" ] || { echo "Starting the programs again ..."; docker start $RUNNING >/dev/null; }
API="$(container api)"
if [ -n "$API" ]; then
  for _ in $(seq 60); do docker exec "$API" python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health', timeout=2)" 2>/dev/null && break; sleep 1; done
  docker exec -i "$API" python - <<'PY' || OK=0
import asyncio, sys
from app import audit
from app.routers import compliance
bad = 0
for name, r in (("action log", audit.verify()), ("evidence log", asyncio.run(compliance.verify()))):
    if r.get("ok"):
        print("The", name, "verifies:", r.get("length"), "records.")
    else:
        bad = 1
        print("The", name, "does NOT verify:", r.get("reason"), "- are these the keys it was written with?")
sys.exit(bad)
PY
fi
[ "$OK" = 1 ] && echo "Done. VYREX is as it was at that moment." || die "Finished, but not everything is right: read the lines above."
