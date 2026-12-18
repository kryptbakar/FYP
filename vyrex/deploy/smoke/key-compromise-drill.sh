#!/usr/bin/env bash
# FR-SEC-07 (c) compromise drill, laptop rehearsal (`make key-compromise-drill`). It follows
# docs/runbooks/KEY-COMPROMISE.md on THROWAWAY state: its own Docker network and Postgres
# ("vyrexdrill"), the current repo code in the vyrex-api image, fresh keys. Nothing of the
# demo stack is read or written. The lab-cluster run stays (c)'s final evidence.
#
# Story: both audit chains are written under key k0 and anchored by the auditor; k0 is then
# declared STOLEN. Response: check the chains against the anchors, rotate the audit key,
# carry on writing under k1, re-anchor, replace the agent credential, re-key the agent out of
# band. The attacker then uses k0, and the old credential, and is refused each time.
#
#   bash deploy/smoke/key-compromise-drill.sh [OUT]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
OUT="${1:-eval/results/key-compromise-drill-$(date +%Y%m%d)}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
RES="$OUT/result.md"
NET=vyrexdrill; PG=vyrexdrill-pg; IMG=${DRILL_API_IMAGE:-vyrex-api}
WORK="$(mktemp -d)"; chmod 700 "$WORK"
cleanup() { docker rm -f "$PG" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT
cleanup; WORK="$(mktemp -d)"; chmod 700 "$WORK"
mkdir -p "$WORK/anchors" "$WORK/auditor" "$WORK/out"
FAILS=0; T0=$(date +%s)
{ echo "# FR-SEC-07 (c) key-compromise drill, laptop rehearsal ($(date -u +%FT%TZ))"; echo
  echo "Throwaway network + Postgres; current repo code in \`$IMG\`. Runbook: docs/runbooks/KEY-COMPROMISE.md."; echo; } >"$RES"
pass() { echo "PASS  $*" | tee -a "$RES"; }
fail() { echo "FAIL  $*" | tee -a "$RES"; FAILS=$((FAILS + 1)); }
note() { echo "      $*" | tee -a "$RES"; }
step() { printf '\n## %s\n\n' "$*" | tee -a "$RES"; }

docker network create "$NET" >/dev/null
PGPW=$(openssl rand -hex 16); KEY_A=$(openssl rand -hex 32)
docker run -d --name "$PG" --network "$NET" -e POSTGRES_DB=soc_central -e POSTGRES_USER=soc \
  -e POSTGRES_PASSWORD="$PGPW" postgres:16.15 >/dev/null
for _ in $(seq 60); do docker exec "$PG" pg_isready -U soc -d soc_central >/dev/null 2>&1 && break; sleep 1; done
sleep 2

# The auditor's key pair, made on "their machine" (a separate folder the API never mounts).
docker run --rm -v "$ROOT/tools/audit-anchor:/t:ro" -v "$WORK/auditor:/a" --entrypoint python "$IMG" \
  /t/anchor.py keygen /a/auditor.secret.json /a/auditor.pub >/dev/null
AUDITOR_PUB=$(grep -v '^untrusted comment' "$WORK/auditor/auditor.pub")

base_env() {
  printf '%s\n' "POSTGRES_HOST=$PG" "POSTGRES_PASSWORD=$PGPW" "POSTGRES_DB=soc_central" "POSTGRES_USER=soc" \
    "SOC_ENV=production" "AUDIT_ANCHOR_DIR=/anchors" "AUDIT_ANCHOR_PUBKEY=$AUDITOR_PUB" "PYTHONDONTWRITEBYTECODE=1"
}
{ base_env; echo "AUDIT_HMAC_KEY=$KEY_A"; } >"$WORK/env.k0"
ENV="$WORK/env.k0"
api() {  # run a step with the current settings (ENV)
  docker run --rm --network "$NET" --env-file "$ENV" -v "$ROOT:/repo:ro" -v "$WORK/anchors:/anchors:ro" \
    -v "$WORK/out:/out" -w /repo/services/api --entrypoint python "$IMG" "$@"
}
drill() { api /repo/deploy/smoke/key_drill.py "$@"; }
anchor_now() {  # checkpoint (operator) -> signed (auditor, own machine) -> write-once folder
  local f; f=$(api -m app.anchors checkpoint /out 2>/dev/null | head -1); f=$(basename "$f")
  docker run --rm -v "$ROOT/tools/audit-anchor:/t:ro" -v "$WORK/auditor:/a:ro" -v "$WORK/out:/o" \
    --entrypoint python "$IMG" /t/anchor.py sign "/o/$f" /a/auditor.secret.json >/dev/null
  cp "$WORK/out/$f" "$WORK/out/$f.minisig" "$WORK/anchors/"
  echo "$f"
}
verify_json() { drill verify 2>/dev/null || true; }
field() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {'d': d}))" "$1"; }

step "1. Normal operation: both chains written under k0 and anchored by the auditor"
drill setup >/dev/null
drill write 4 >/dev/null
f=$(anchor_now); note "auditor signed $f"
v=$(verify_json)
[ "$(echo "$v" | field 'd["action_audit"]["ok"] and d["compliance_evidence"]["ok"]')" = True ] \
  && [ "$(echo "$v" | field 'd["action_audit"]["anchor"]["anchors_checked"]')" = 1 ] \
  && pass "both chains verify and agree with the auditor's checkpoint (4 + 4 records)" \
  || { fail "baseline verify: $v"; }
T1=$(drill issue agent-001 2>/dev/null)
drill auth agent-001 "$T1" 2>/dev/null && pass "agent-001 enrolled; its credential is accepted" || fail "fresh credential refused"

step "2. Incident: k0 (the audit HMAC key) and agent-001's host are compromised"
TI=$(date +%s)
v=$(verify_json)
[ "$(echo "$v" | field 'd["action_audit"]["ok"] and d["compliance_evidence"]["ok"]')" = True ] \
  && pass "first check: both chains still agree with the last signed checkpoint (no rewrite before it)" \
  || fail "chains disagree with the anchors: $v"
note "records after the latest anchor (exposure window, protected only by the stolen key): audit $(echo "$v" | field 'd["action_audit"]["anchor"]["records_after_latest_anchor"]'), evidence $(echo "$v" | field 'd["compliance_evidence"]["anchor"]["records_after_latest_anchor"]')"

step "3. Re-key the audit chains (writers stopped; app.audit_keys rotate)"
if api -m app.audit_keys rotate --kid k1 --out /out/rotation.env >"$WORK/rotate.json" 2>"$WORK/rotate.err"; then
  pass "rotate: k0 retired at audit seq $(field 'd["boundaries"]["audit"]' <"$WORK/rotate.json"), evidence seq $(field 'd["boundaries"]["evidence"]' <"$WORK/rotate.json")"
else fail "rotate refused: $(cat "$WORK/rotate.err")"; fi
[ "$(stat -c %a "$WORK/out/rotation.env" 2>/dev/null || stat -f %Lp "$WORK/out/rotation.env")" = 600 ] \
  && pass "rotation file is 0600 and no secret was printed" || fail "rotation file permissions"
grep -q "$KEY_A" "$WORK/rotate.json" && fail "the old key appeared in the output" || true
{ base_env; grep -v '^#' "$WORK/out/rotation.env"; } >"$WORK/env.k1"
ENV="$WORK/env.k1"
drill write 3 >/dev/null
v=$(verify_json)
[ "$(echo "$v" | field 'd["action_audit"]["ok"] and d["compliance_evidence"]["ok"]')" = True ] \
  && [ "$(echo "$v" | field 'd["action_audit"]["records_by_key"]')" = "{'k0': 4, 'k1': 3}" ] \
  && [ "$(echo "$v" | field 'd["compliance_evidence"]["records_by_key"]')" = "{'k0': 4, 'k1': 3}" ] \
  && pass "after restart both writers sign with k1; history under k0 still verifies (4 k0 + 3 k1 per chain)" \
  || fail "post-rotation verify: $v"

step "4. Re-anchor"
f=$(anchor_now); note "auditor signed $f"
v=$(verify_json)
[ "$(echo "$v" | field 'd["action_audit"]["anchor"]["anchors_checked"]')" = 2 ] \
  && [ "$(echo "$v" | field 'd["action_audit"]["anchor"]["records_after_latest_anchor"]')" = 0 ] \
  && [ "$(echo "$v" | field 'd["compliance_evidence"]["anchor"]["records_after_latest_anchor"]')" = 0 ] \
  && pass "both chains re-anchored: 2 checkpoints agree, 0 records after the latest" || fail "re-anchor: $v"

step "5. Re-enrol agent-001: new credential (the host-side re-key is step 7)"
T2=$(drill issue agent-001 2>/dev/null)
drill auth agent-001 "$T2" 2>/dev/null && pass "new credential accepted" || fail "new credential refused"
if drill auth agent-001 "$T1" 2>"$WORK/auth.err"; then fail "the OLD credential is still accepted"
else pass "old credential refused ($(cat "$WORK/auth.err"))"; fi
TD=$(( $(date +%s) - TI ))
note "incident declared -> chains re-keyed, re-anchored and agent re-credentialed: ${TD} s (scripted; the lab run adds human steps)"

step "6. The attacker uses the stolen k0"
ENV="$WORK/env.k1" drill forge "$KEY_A" >/dev/null
v=$(verify_json)
if [ "$(echo "$v" | field 'd["action_audit"]["ok"]')" = False ]; then
  pass "a record correctly signed with the stolen k0, appended after the rotation, is refused: $(echo "$v" | field 'd["action_audit"]["reason"]')"
else fail "forged k0 record accepted: $v"; fi
[ "$(echo "$v" | field 'd["compliance_evidence"]["ok"]')" = True ] && pass "the other chain is unaffected" || fail "evidence chain: $v"

step "7. Agent side: out-of-band re-key of the host (agent/packaging/rekey-agent.sh)"
if sh agent/packaging/test-rekey.sh >"$OUT/agent-rekey.log" 2>&1; then
  pass "rekey-agent.sh, no network: $(tail -1 "$OUT/agent-rekey.log")"
else fail "rekey-agent.sh tests: $(tail -1 "$OUT/agent-rekey.log")"; fi
if bash scripts/test-live.sh agent -run StolenKey -v >"$OUT/agent-go.log" 2>&1 && grep -q -- "--- PASS: TestAStolenKeySurvivesInBandRolloverButNotTheRekey" "$OUT/agent-go.log"; then
  pass "agent code: an attacker-added key survives the in-band rollover, and is refused after the re-key"
else fail "agent Go test (see agent-go.log)"; fi

printf '\n%s failure(s); drill took %s s\n' "$FAILS" "$(( $(date +%s) - T0 ))" | tee -a "$RES"
[ "$FAILS" -eq 0 ]
