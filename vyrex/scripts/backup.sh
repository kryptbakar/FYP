#!/usr/bin/env bash
# Make one encrypted backup of this VYREX installation.
#
#   make backup                    findings, cases, decisions, both logs, users, settings and keys
#   make backup EVENTS=1           the raw events as well (they can be large)
#
# Every run makes a new folder vyrex-backup-YYYYMMDD-HHMMSS in BACKUP_DIR (~/vyrex-backups). Copy it
# to a disk that is not in this machine. Everything in it is encrypted with a passphrase: it holds
# password hashes and the signing keys. Without the passphrase nobody can read it, you included.
#
#   BACKUP_PASSPHRASE_FILE=/path   where the passphrase is (for a timer); else it is asked for
#   KEEP=14                        older backups made by this script are removed; 0 keeps all
#
# Bring it back with: make restore FROM=<folder>
set -euo pipefail
cd "$(dirname "$0")/.."
PROJECT="${COMPOSE_PROJECT_NAME:-vyrex}"
ROOT="${BACKUP_DIR:-$HOME/vyrex-backups}"
ENVF="${ENV_FILE:-.env}"
CERTS="${CERTS_DIR:-certs}"
KEEP="${KEEP:-14}"
. scripts/lib/backup-common.sh

need_openssl
DB="$(container postgres)"; [ -n "$DB" ] || die "The database of project '$PROJECT' is not running: docker compose up -d postgres"
[ -f "$ENVF" ] || die "There is no $ENVF, so the keys could not be saved."
passphrase new

umask 077
mkdir -p "$ROOT"
NAME="vyrex-backup-$(date +%Y%m%d-%H%M%S)"
OUT="$ROOT/$NAME.partial"
mkdir "$OUT"
trap 'rm -rf "${OUT:?}"' EXIT       # half a backup must not be taken for one

echo "Saving the database ..."
# One transaction for the counts and the copy, so that the two describe the same moment.
sed -e '/^@COUNTS@$/{r scripts/lib/count-main.sql' -e 'd;}' scripts/lib/dump-main.sh | docker exec -i "$DB" sh -s | seal > "$OUT/main.dump.enc"
docker exec "$DB" sh -c 'cat /tmp/vyrex-backup.counts && rm -f /tmp/vyrex-backup.counts' > "$OUT/counts.txt"
grep -q '^table findings ' "$OUT/counts.txt" || die "The database did not give a complete copy."

if [ "${EVENTS:-}" = 1 ]; then
  TS="$(container timescaledb)"; [ -n "$TS" ] || die "The event store is not running."
  echo "Saving the raw events ..."
  docker exec "$TS" sh -c 'pg_dump -Fc -U "$POSTGRES_USER" -d "$POSTGRES_DB" 2>/tmp/dump.err || { cat /tmp/dump.err >&2; exit 1; }' | seal > "$OUT/events.dump.enc"
  docker exec "$TS" sh -c 'psql -At -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT count(*) FROM telemetry_raw"' | sed 's/^/events /' >> "$OUT/counts.txt"
fi

echo "Saving the settings and keys ..."
tar -cf - -C "$(dirname "$ENVF")" "$(basename "$ENVF")" -C "$(cd "$(dirname "$CERTS")" && pwd)" "$(basename "$CERTS")" | seal > "$OUT/keys.tar.enc"

# The list of checksums is encrypted too: whoever changes a file cannot make a list that fits.
{ echo "vyrex-backup 1"; echo "made $(date -u +%Y-%m-%dT%H:%M:%SZ)"; echo "project $PROJECT"
  (cd "$OUT" && for f in *.enc; do echo "sum $(sha256 "$f") $f"; done); cat "$OUT/counts.txt"; } > "$OUT/list"
seal < "$OUT/list" > "$OUT/list.enc"
rm "$OUT/counts.txt" "$OUT/list"

echo "Reading it back ..."
unseal < "$OUT/main.dump.enc" | docker exec -i "$DB" pg_restore --list > "$OUT/.toc" || die "The copy cannot be read back."
grep -q "TABLE DATA public findings" "$OUT/.toc" || die "The copy has no findings table."
rm "$OUT/.toc"
printf 'A VYREX backup. Encrypted. Bring it back with: make restore FROM=<this folder>\n' > "$OUT/README.txt"
mv "$OUT" "$ROOT/$NAME"; trap - EXIT

SIZE="$(du -sk "$ROOT/$NAME" | cut -f1)"
printf '%s' "INSERT INTO heartbeats (name, at, detail) VALUES ('backup', now(), '{\"kb\":$SIZE,\"events\":$([ "${EVENTS:-}" = 1 ] && echo true || echo false)}') ON CONFLICT (name) DO UPDATE SET at = now(), detail = EXCLUDED.detail;" \
  | docker exec -i "$DB" sh -c 'psql -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' >/dev/null || echo "NOTE: VYREX could not be told that a backup was made."

if [ "$KEEP" -gt 0 ]; then            # only folders this script named, never anything else in there
  ls -1 "$ROOT" | grep -E '^vyrex-backup-[0-9]{8}-[0-9]{6}$' | sort -r | tail -n +"$((KEEP + 1))" | while read -r old; do
    rm -rf "${ROOT:?}/${old:?}"; echo "Removed the old backup $old."
  done
fi
echo "Done: $ROOT/$NAME ($SIZE KB)."
echo "It is on the same disk as VYREX. Copy it to a USB disk, and keep the passphrase somewhere else."
