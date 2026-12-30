#!/usr/bin/env bash
# Connect VYREX to the site's mail server: to send alerts and answers, and to read the mailbox people
# forward suspicious e-mails to. Asks, keeps the answers in .env, restarts the API and tries it.
#
#   bash scripts/mail-connect.sh          ask, keep, restart, try
#   bash scripts/mail-connect.sh --off    stop reading the mailbox (alerts by e-mail stay)
#
# Passwords are not shown while you type them, not printed, and not passed on a command line.
set -euo pipefail
cd "$(dirname "$0")/.."
ENVF="${ENV_FILE:-.env}"; [ -f "$ENVF" ] || { echo "There is no $ENVF yet: make env" >&2; exit 1; }
read -r -a DC <<< "${COMPOSE:-docker compose}"
of() { sed -n "s/^$1=//p" "$ENVF" | tail -1 | tr -d '\r' | sed "s/^'\(.*\)'\$/\1/"; }
kept() { local v; v="$(of "$1")"; printf %s "${v:-$2}"; }      # what .env says, else this
keep() {   # NAME value ...: replaces these lines, keeps the file's own permissions
  local tmp names=""; tmp="$(mktemp "$ENVF.XXXXXX")"; chmod 600 "$tmp"
  local i; for ((i = 1; i <= $#; i += 2)); do names="$names${names:+\\|}${!i}"; done
  grep -v "^\($names\)=" "$ENVF" > "$tmp" || true
  while [ $# -gt 0 ]; do
    # In single quotes Compose takes every sign as it is ($, #, spaces).
    if printf %s "$2" | LC_ALL=C grep -q '[^A-Za-z0-9_.,:/@+=-]'; then printf "%s='%s'\n" "$1" "$2"; else printf '%s=%s\n' "$1" "$2"; fi >> "$tmp"; shift 2
  done
  cat "$tmp" > "$ENVF"; rm -f "${tmp:?}"
}
files() { of COMPOSE_FILE; }
GATE=docker-compose.airgap.mail.yml

if [ "${1:-}" = --off ]; then
  keep REPORT_IMAP_HOST "" REPORT_IMAP_USER "" REPORT_IMAP_PASSWORD ""
  "${DC[@]}" up -d api
  echo "VYREX no longer reads the mailbox. The mailbox itself was never changed."; exit 0
fi

put() {    # variable, question, pattern, what is right, value when empty
  local v; while :; do
    read -r -p "$2${5:+ [$5]}: " v || { echo; exit 1; }; v="${v:-${5:-}}"
    printf %s "$v" | grep -Eq "^($3)\$" && break; echo "  $4" >&2
  done; printf -v "$1" %s "$v"
}
secret() { # variable, question, the one kept so far
  local v; while :; do
    read -r -s -p "$2${3:+ [keep the one from before]}: " v || { echo; exit 1; }; echo; v="${v:-${3:-}}"
    case "$v" in *"'"*) echo "  A password with a ' in it cannot be kept in $ENVF" >&2 ;; *) break ;; esac
  done; printf -v "$1" %s "$v"
}
HOST='[A-Za-z0-9][A-Za-z0-9.-]{0,250}' PORT='[1-9][0-9]{0,4}' TLS='tls|starttls|none'
echo "First the server VYREX sends with (SMTP). The person who runs your mail server knows these."
put smtp "Its name, for example mail.site.edu" "$HOST" "a name such as mail.site.edu" "$(of SMTP_HOST)"
put sport "Port" "$PORT" "a number: 25, 587 or 465" "$(kept SMTP_PORT 587)"
put stls "Encryption: tls (465), starttls (587) or none" "$TLS" "tls, starttls or none" "$(kept SMTP_TLS starttls)"
put suser "User name, or - when it needs none" '[^[:space:]]{1,200}' "no spaces" "$(kept SMTP_USER -)"; [ "$suser" != - ] || suser=""
spass=""; [ -z "$suser" ] || secret spass "Password" "$(of SMTP_PASSWORD)"
put from "VYREX sends as" '[^[:space:]@]+@[A-Za-z0-9.-]+' "an address such as vyrex@site.edu" "$(of SMTP_FROM)"
echo; echo "Now the mailbox people forward suspicious e-mails to (IMAP). Make one only for this."
put box "Its address, for example report@site.edu" '[^[:space:]@]+@[A-Za-z0-9.-]+' "an address such as report@site.edu" "$(of REPORT_ADDRESS)"
put imap "Name of the server it is on" "$HOST" "a name such as mail.site.edu" "$(kept REPORT_IMAP_HOST "$smtp")"
put iport "Port" "$PORT" "a number: 993 or 143" "$(kept REPORT_IMAP_PORT 993)"
put itls "Encryption: tls (993), starttls (143) or none" "$TLS" "tls, starttls or none" "$(kept REPORT_IMAP_TLS tls)"
put iuser "User name" '[^[:space:]]{1,200}' "no spaces" "$(kept REPORT_IMAP_USER "$box")"
secret ipass "Password" "$(of REPORT_IMAP_PASSWORD)"
[ -n "$ipass" ] || { echo "Without a password the mailbox cannot be read." >&2; exit 1; }
put own "Mail domains of your site, with commas. Only these people get answers" '[A-Za-z0-9.-]+\.[A-Za-z]{2,}(,[A-Za-z0-9.-]+\.[A-Za-z]{2,})*' "for example site.edu,students.site.edu" "$(kept OWN_DOMAINS "${box#*@}")"
put contact "How people reach the security team, written into every answer" "[^']{0,200}" "without a '" "$(of REPORT_CONTACT)"
[ "$itls" != none ] || echo "NOTE: without encryption the password and the reports can be read on the way." >&2

if files | grep -q airgap; then
  echo; echo "This site is sealed. One guarded way is opened, to your mail server only ($GATE)."
  find_ip() { python3 -c 'import socket,sys; print(socket.gethostbyname(sys.argv[1]))' "$1" 2>/dev/null || true; }
  IP='10\.[0-9.]+|192\.168\.[0-9.]+|172\.(1[6-9]|2[0-9]|3[01])\.[0-9.]+'
  put sip "Address (number) of $smtp" "$IP" "an address inside the site, such as 10.0.5.25" "$(find_ip "$smtp" | grep -E "^($IP)\$" || true)"
  iip="$sip"; [ "$imap" = "$smtp" ] || put iip "Address (number) of $imap" "$IP" "an address inside the site, such as 10.0.5.25" "$(find_ip "$imap" | grep -E "^($IP)\$" || true)"
  second="$imap"; [ "$imap" != "$smtp" ] || second=mailgate-2          # one name may stand there only once
  keep MAILGATE "$sport=$sip:$sport $iport=$iip:$iport" MAILGATE_NAME_1 "$smtp" MAILGATE_NAME_2 "$second"
  files | grep -q "$GATE" || keep COMPOSE_FILE "$(files):$GATE"
fi
keep SMTP_HOST "$smtp" SMTP_PORT "$sport" SMTP_TLS "$stls" SMTP_USER "$suser" SMTP_PASSWORD "$spass" SMTP_FROM "$from" REPORT_ADDRESS "$box" REPORT_IMAP_HOST "$imap" REPORT_IMAP_PORT "$iport" \
     REPORT_IMAP_TLS "$itls" REPORT_IMAP_USER "$iuser" REPORT_IMAP_PASSWORD "$ipass" OWN_DOMAINS "$own" REPORT_CONTACT "$contact"
echo "Kept in $ENVF."
build=(); [ ! -f services/api/Dockerfile ] || [ "${NO_BUILD:-}" = 1 ] || build=(--build)
if files | grep -q "$GATE"; then "${DC[@]}" up -d ${build[@]+"${build[@]}"} mailgate api; else "${DC[@]}" up -d ${build[@]+"${build[@]}"} api; fi
echo "Trying it ..."
for _ in $(seq 40); do "${DC[@]}" exec -T api python -c 'import urllib.request as u; u.urlopen("http://127.0.0.1:8000/health", timeout=3)' >/dev/null 2>&1 && ok=1 && break; sleep 2; done
[ "${ok:-}" = 1 ] || { echo "The API did not start: docker compose logs api" >&2; exit 1; }
"${DC[@]}" exec -T api python -m app.mailbox
