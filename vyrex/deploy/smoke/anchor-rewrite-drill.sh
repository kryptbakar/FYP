#!/usr/bin/env bash
# FR-SEC-08 (c) on a REAL database (`make anchor-drill`): an insider who is a database
# superuser AND holds the audit HMAC key drops the append-only triggers, edits a record,
# recomputes every later hash with the real key and puts the triggers back. The chain then
# verifies on its own; the auditor's signed checkpoint is what must catch it.
# (services/api/tests/test_anchors.py does the same on row copies; this is the end-to-end run.)
#
# Throwaway state only: its own Docker network and Postgres ("vyrexanchor"), fresh keys, the
# current repo code in the vyrex-api image. Nothing of the demo stack is read or written.
#
#   bash deploy/smoke/anchor-rewrite-drill.sh [OUT]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
OUT="${1:-eval/results/anchor-drill-$(date +%Y%m%d)}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
RES="$OUT/result.md"
NET=vyrexanchor; PG=vyrexanchor-pg; IMG=${DRILL_API_IMAGE:-vyrex-api}
WORK="$(mktemp -d)"; chmod 700 "$WORK"
cleanup() { docker rm -f "$PG" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT
cleanup; WORK="$(mktemp -d)"; chmod 700 "$WORK"
mkdir -p "$WORK/anchors" "$WORK/auditor" "$WORK/out"
FAILS=0; T0=$(date +%s)
{ echo "# FR-SEC-08 (c) anchor drill on a real database ($(date -u +%FT%TZ))"; echo
  echo "Throwaway network + Postgres 16; current repo code in \`$IMG\`. The insider is a database"
  echo "superuser and holds the audit HMAC key; the auditor's key and the anchor folder are out of reach."; echo; } >"$RES"
pass() { echo "PASS  $*" | tee -a "$RES"; }
fail() { echo "FAIL  $*" | tee -a "$RES"; FAILS=$((FAILS + 1)); }
note() { echo "      $*" | tee -a "$RES"; }
step() { printf '\n## %s\n\n' "$*" | tee -a "$RES"; }

docker network create "$NET" >/dev/null
PGPW=$(openssl rand -hex 16); KEY=$(openssl rand -hex 32)
docker run -d --name "$PG" --network "$NET" -e POSTGRES_DB=soc_central -e POSTGRES_USER=soc \
  -e POSTGRES_PASSWORD="$PGPW" postgres:16.15 >/dev/null
for _ in $(seq 60); do docker exec "$PG" pg_isready -U soc -d soc_central >/dev/null 2>&1 && break; sleep 1; done
sleep 2

docker run --rm -v "$ROOT/tools/audit-anchor:/t:ro" -v "$WORK/auditor:/a" --entrypoint python "$IMG" \
  /t/anchor.py keygen /a/auditor.secret.json /a/auditor.pub >/dev/null
AUDITOR_PUB=$(grep -v '^untrusted comment' "$WORK/auditor/auditor.pub")
printf '%s\n' "POSTGRES_HOST=$PG" "POSTGRES_PASSWORD=$PGPW" "POSTGRES_DB=soc_central" "POSTGRES_USER=soc" \
  "SOC_ENV=production" "AUDIT_ANCHOR_DIR=/anchors" "AUDIT_ANCHOR_PUBKEY=$AUDITOR_PUB" \
  "AUDIT_HMAC_KEY=$KEY" "PYTHONDONTWRITEBYTECODE=1" >"$WORK/env"
api() {
  docker run --rm --network "$NET" --env-file "$WORK/env" -v "$ROOT:/repo:ro" -v "$WORK/anchors:/anchors:ro" \
    -v "$WORK/out:/out" -w /repo/services/api --entrypoint python "$IMG" "$@"
}
drill() { api /repo/deploy/smoke/anchor_drill.py "$@"; }
anchor_now() {  # operator writes the checkpoint; the auditor signs it on their machine; write-once folder
  local f; f=$(api -m app.anchors checkpoint /out 2>/dev/null | head -1); f=$(basename "$f")
  docker run --rm -v "$ROOT/tools/audit-anchor:/t:ro" -v "$WORK/auditor:/a:ro" -v "$WORK/out:/o" \
    --entrypoint python "$IMG" /t/anchor.py sign "/o/$f" /a/auditor.secret.json >/dev/null
  cp "$WORK/out/$f" "$WORK/out/$f.minisig" "$WORK/anchors/"
  sleep 1   # checkpoint names carry the second
  echo "$f"
}
fresh() {  # empty chains, no anchors: each scenario starts from the same state
  docker exec "$PG" psql -U soc -d soc_central -qc "DROP SCHEMA public CASCADE; CREATE SCHEMA public;" >/dev/null 2>&1
  find "$WORK/anchors" "$WORK/out" -type f -delete
  drill setup >/dev/null
}
v() { drill verify 2>/dev/null || true; }
field() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {'d': d}))" "$1"; }
GUARDS='["action_audit_append_only", "action_audit_no_truncate", "compliance_evidence_append_only", "compliance_evidence_no_truncate"]'

step "A. Rewrite inside the anchored part of each chain"
fresh; drill write 5 >/dev/null
f=$(anchor_now); note "auditor signed $f over 5 + 5 records"
drill write 3 >/dev/null
r=$(v)
[ "$(echo "$r" | field 'd["action_audit"]["ok"] and d["compliance_evidence"]["ok"]')" = True ] \
  && pass "baseline: both chains verify and agree with the checkpoint (8 records each, 3 after the anchor)" \
  || fail "baseline: $r"
for t in action_audit compliance_evidence; do
  if msg=$(drill plain-update "$t" 2>&1); then pass "$t: a plain UPDATE is refused by the trigger ($msg)"
  else fail "$t: a plain UPDATE went through"; fi
done
[ "$(drill triggers)" = "$GUARDS" ] && pass "all four guard triggers present before the attack" || fail "guards: $(drill triggers)"
for t in action_audit compliance_evidence; do
  note "insider: $(drill rewrite "$t" 2 2>&1)"
done
[ "$(drill triggers)" = "$GUARDS" ] && pass "the insider put all four triggers back (nothing looks touched)" \
  || fail "guards after the attack: $(drill triggers)"
r=$(v); echo "$r" >"$OUT/A-verify.json"
for t in action_audit compliance_evidence; do
  [ "$(echo "$r" | field "d['$t']['chain_ok']")" = True ] \
    && pass "$t: the rewritten chain verifies ON ITS OWN (the key was used): the key alone proves nothing" \
    || fail "$t: chain-only check unexpectedly failed: $(echo "$r" | field "d['$t']['chain_reason']")"
  [ "$(echo "$r" | field "d['$t']['anchor_ok']")" = False ] \
    && pass "$t: the anchor catches it: $(echo "$r" | field "d['$t']['anchor_reason']")" \
    || fail "$t: rewrite NOT caught by the anchor"
done
f=$(anchor_now); note "auditor is then talked into signing a new checkpoint over the rewritten chains ($f)"
r=$(v)
[ "$(echo "$r" | field 'd["action_audit"]["anchor_ok"] or d["compliance_evidence"]["anchor_ok"]')" = False ] \
  && [ "$(echo "$r" | field 'd["action_audit"]["anchors_checked"]')" = 2 ] \
  && pass "every anchor is checked, so the earlier one still fails both chains: a later signature cannot launder a rewrite" \
  || fail "a later checkpoint hid the rewrite: $r"

step "B. Delete anchored records from the end (truncation)"
fresh; drill write 5 >/dev/null
f=$(anchor_now); note "auditor signed $f over 5 + 5 records"
for t in action_audit compliance_evidence; do drill truncate "$t" 2 >/dev/null; done
r=$(v); echo "$r" >"$OUT/B-verify.json"
for t in action_audit compliance_evidence; do
  [ "$(echo "$r" | field "d['$t']['chain_ok']")" = True ] && [ "$(echo "$r" | field "d['$t']['anchor_ok']")" = False ] \
    && pass "$t: 3 records verify on their own; the anchor catches the 2 removed: $(echo "$r" | field "d['$t']['anchor_reason']")" \
    || fail "$t: truncation: $(echo "$r" | field "d['$t']")"
done

step "C. Rewrite AFTER the latest anchor (the limit, reported, not a pass condition)"
fresh; drill write 5 >/dev/null
f=$(anchor_now); note "auditor signed $f over 5 + 5 records"
drill write 3 >/dev/null
for t in action_audit compliance_evidence; do drill rewrite "$t" 7 >/dev/null; done
r=$(v); echo "$r" >"$OUT/C-verify.json"
if [ "$(echo "$r" | field 'd["action_audit"]["ok"] and d["compliance_evidence"]["ok"]')" = True ]; then
  note "NOT detected, as designed: records newer than the latest anchor rest on the key alone."
  note "verify reports them: records_after_latest_anchor = $(echo "$r" | field 'd["action_audit"]["records_after_latest_anchor"]') (audit), $(echo "$r" | field 'd["compliance_evidence"]["records_after_latest_anchor"]') (evidence)."
  note "With a checkpoint every day (fit (a)), this window is at most one day of records."
else note "unexpected: the tail rewrite was caught: $r"; fi

step "D. The anchor folder is out of the API's reach"
w=$(api -c "
try:
    open('/anchors/checkpoint-forged.json', 'w').write('{}'); print('written')
except OSError as e:
    print(e.strerror)" 2>&1 | tail -1)
[ "$w" = "Read-only file system" ] \
  && pass "the API container cannot write into /anchors ($w; production: write-once media)" \
  || fail "anchor folder write test: $w"

printf '\n%s failure(s); drill took %s s\n' "$FAILS" "$(( $(date +%s) - T0 ))" | tee -a "$RES"
[ "$FAILS" -eq 0 ]
