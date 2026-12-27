# Runs inside the postgres container (sh). The dump goes to stdout, the counts to a file, both seen
# from one exported snapshot.
set -eu
D="$(mktemp -d)"; trap 'rm -rf "$D"' EXIT
mkfifo "$D/in"
psql -qAt -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" < "$D/in" > "$D/out" 2> "$D/err" &
exec 4> "$D/in"
cat >&4 <<'SQL'
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT 'snapshot ' || pg_export_snapshot();
@COUNTS@
SELECT 'end';
SQL
i=0
until grep -q '^end$' "$D/out"; do
  i=$((i + 1)); [ -s "$D/err" ] && { cat "$D/err" >&2; exit 1; }; [ "$i" -lt 1200 ] || { echo "the database did not answer" >&2; exit 1; }
  sleep 0.1
done
SNAP="$(sed -n 's/^snapshot //p' "$D/out")"
grep -v '^snapshot \|^end$' "$D/out" > /tmp/vyrex-backup.counts
pg_dump -Fc --no-owner --snapshot="$SNAP" -U "$POSTGRES_USER" -d "$POSTGRES_DB"
echo 'COMMIT;' >&4; exec 4>&-
wait
