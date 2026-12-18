#!/bin/sh
# FR-SEC-07 (c) test: out-of-band agent re-enrolment after a command-key compromise
# (rekey-agent.sh), in a container with NO network.
#
# The host starts in the state an attacker leaves behind: pinned key K1 (stolen), K3 added
# in-band by the attacker with K1, K0 retired long ago. A good kit pins K2 with a new mTLS
# identity and credential. Checks:
#   after re-enrolment the agent state trusts ONLY K2: K1 and the never-seen K3 are retired;
#   the new cert/key/CA and token are installed with tight permissions, a backup is kept;
#   refused, with every file byte-for-byte unchanged: no command_keys.pub, a malformed key,
#     a kit pinning a retired key, a cert from another CA, a key not matching its cert,
#     a partial identity, a malformed token;
#   a re-key whose health check fails is rolled back to the previous files.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
IMG=vyrex-agent-pkgtest:local
docker image inspect "$IMG" >/dev/null 2>&1 || printf 'FROM debian:trixie\nRUN apt-get update -qq && apt-get install -y -qq openssl >/dev/null && rm -rf /var/lib/apt/lists/*\n' \
  | docker build -q -t "$IMG" - >/dev/null

docker run --rm --network none -v "$HERE:/p:ro" "$IMG" sh -c '
  set -eu
  pass=0; fail=0
  ok()  { pass=$((pass+1)); echo "ok   $1"; }
  bad() { fail=$((fail+1)); echo "FAIL $1"; }
  if getent hosts deb.debian.org >/dev/null 2>&1 || (exec 3<>/dev/tcp/1.1.1.1/443) 2>/dev/null; then
    bad "container has network"; else ok "no network in the container (no DNS, no route)"; fi
  cd /tmp
  pub() { openssl genpkey -algorithm ed25519 2>/dev/null | openssl pkey -pubout -outform DER 2>/dev/null | tail -c 32 | openssl base64 -A; }
  K0=$(pub); K1=$(pub); K2=$(pub); K3=$(pub)
  ca() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $1.key -out $1.crt -days 1 -subj "/CN=$1" 2>/dev/null; }
  leaf() { openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $2.key -out $2.csr -subj "/CN=agent-001" 2>/dev/null
           openssl x509 -req -in $2.csr -CA $1.crt -CAkey $1.key -CAcreateserial -days 1 -out $2.crt 2>/dev/null; }
  ca oldca; leaf oldca oldleaf; ca newca; leaf newca newleaf; ca evilca; leaf evilca evilleaf

  H=/host
  mkhost() {
    rm -rf $H; mkdir -p $H/etc/vyrex $H/certs $H/var/lib/vyrex-agent
    printf "API_URL=https://api:8443\nSERVER_PUBKEY=/certs/command.pub\nAGENT_STATE_DIR=/var/lib/vyrex-agent\nCA_CERT=/certs/ca.crt\nCLIENT_CERT=/certs/agent.crt\nCLIENT_KEY=/certs/agent.key\nAGENT_API_TOKEN=vxa_old_credential_aaaaaaaaaaaaaaaaaaaa\n" > $H/etc/vyrex/agent.env
    echo "$K1" > $H/certs/command.pub
    printf "{\"added\":[\"%s\"],\"retired\":[\"%s\"]}" "$K3" "$K0" > $H/var/lib/vyrex-agent/command_keys.json
    cp oldca.crt $H/certs/ca.crt; cp oldleaf.crt $H/certs/agent.crt; cp oldleaf.key $H/certs/agent.key
  }
  mkkit() { rm -rf /kit; mkdir /kit; echo "$K2" > /kit/command_keys.pub; echo "$K1" > /kit/retire.pub
            cp newca.crt /kit/ca.crt; cp newleaf.crt /kit/agent.crt; cp newleaf.key /kit/agent.key
            echo "vxa_new_credential_bbbbbbbbbbbbbbbbbbbbbbbb" > /kit/agent_api_token; }
  snap() { find $H -type f ! -path "*rekey-backup*" | sort | xargs sha256sum | sha256sum | cut -c1-16; }
  export DESTDIR=$H NO_SYSTEMCTL=1 HEALTH_CMD=true

  # ---- the good path ----
  mkhost; mkkit
  if sh /p/rekey-agent.sh /kit >/tmp/o 2>&1; then ok "re-enrolment with a good kit ($(tail -1 /tmp/o | cut -c1-70))"
  else bad "good kit refused"; cat /tmp/o; fi
  S=$(cat $H/var/lib/vyrex-agent/command_keys.json)
  echo "$S" | grep -q "\"added\":\[\]" && ok "in-band added keys cleared (the attacker K3 is no longer added)" || bad "added not cleared: $S"
  for k in K0 K1 K3; do eval v=\$$k
    echo "$S" | grep -q "\"$v\"" && ok "$k is retired permanently" || bad "$k not retired: $S"; done
  echo "$S" | grep -q "\"$K2\"" && bad "K2 (the new key) was retired" || ok "K2 is not retired"
  [ "$(grep -v "^#" $H/certs/command.pub)" = "$K2" ] && ok "pinned key file holds only K2" || bad "pinned file: $(cat $H/certs/command.pub)"
  cmp -s $H/certs/agent.crt newleaf.crt && cmp -s $H/certs/ca.crt newca.crt && cmp -s $H/certs/agent.key newleaf.key \
    && ok "new CA, client certificate and key installed" || bad "identity not replaced"
  [ "$(stat -c %a $H/certs/agent.key)" = 600 ] && [ "$(stat -c %a $H/var/lib/vyrex-agent/command_keys.json)" = 600 ] \
    && [ "$(stat -c %a $H/etc/vyrex/agent.env)" = 600 ] && ok "key, state and env file are 0600" || bad "permissions too open"
  [ "$(grep -c "^AGENT_API_TOKEN=" $H/etc/vyrex/agent.env)" = 1 ] && grep -q "^AGENT_API_TOKEN=vxa_new_credential" $H/etc/vyrex/agent.env \
    && grep -q "^API_URL=https://api:8443" $H/etc/vyrex/agent.env && ok "credential replaced, the rest of agent.env kept" || bad "agent.env wrong"
  ls -d $H/etc/vyrex/rekey-backup-* >/dev/null 2>&1 && ok "backup of the previous files kept" || bad "no backup"

  # ---- refused kits change nothing ----
  refused() { name=$1; mkhost; mkkit; eval "$2"; before=$(snap)
    if sh /p/rekey-agent.sh /kit >/tmp/o 2>&1; then bad "$name: accepted"; return; fi
    [ "$(snap)" = "$before" ] && ok "$name: refused, nothing changed ($(grep -m1 REFUSED /tmp/o | cut -c10-80))" \
      || bad "$name: refused but files changed"; }
  refused "no command_keys.pub"            "rm /kit/command_keys.pub"
  refused "malformed command key"          "echo not-a-key > /kit/command_keys.pub"
  refused "kit pins a retired key (K0)"    "echo \"$K0\" > /kit/command_keys.pub"
  refused "certificate from another CA"    "cp evilleaf.crt /kit/agent.crt; cp evilleaf.key /kit/agent.key"
  refused "key does not match certificate" "cp oldleaf.key /kit/agent.key"
  refused "partial identity (no ca.crt)"   "rm /kit/ca.crt"
  refused "malformed credential"           "echo hunter2 > /kit/agent_api_token"

  # ---- failed health check rolls back ----
  mkhost; mkkit; before=$(snap)
  if HEALTH_CMD=false sh /p/rekey-agent.sh /kit >/tmp/o 2>&1; then bad "unhealthy re-key reported success"
  elif [ "$(snap)" = "$before" ]; then ok "unhealthy re-key rolled back, every file restored"
  else bad "rollback left different files"; cat /tmp/o; fi
  echo "$pass passed, $fail failed"; [ $fail = 0 ]'
