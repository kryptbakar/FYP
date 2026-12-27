# Shared by scripts/backup.sh and scripts/restore.sh. Works with bash 3.2 (macOS).
die() { echo "$*" >&2; exit 1; }
container() {
  docker ps -q --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.service=$1" | head -1
}
need_openssl() { command -v openssl >/dev/null || die "openssl is missing on this machine."; }
sha256() { openssl dgst -sha256 -r "$1" | cut -d' ' -f1; }
# The passphrase goes to openssl through a file descriptor, never through the command line, where
# every user of the machine could read it.
passphrase() {
  if [ -n "${BACKUP_PASSPHRASE_FILE:-}" ]; then
    [ -r "$BACKUP_PASSPHRASE_FILE" ] || die "Cannot read BACKUP_PASSPHRASE_FILE."
    PASS="$(head -1 "$BACKUP_PASSPHRASE_FILE" | tr -d '\r\n')"
  elif [ -t 0 ]; then
    printf 'Passphrase for the backup: ' >&2; IFS= read -rs PASS; echo >&2
    if [ "$1" = new ]; then
      printf 'Once more: ' >&2; IFS= read -rs again; echo >&2
      [ "$PASS" = "$again" ] || die "The two are different."
    fi
  else
    die "Nobody is here to type a passphrase: set BACKUP_PASSPHRASE_FILE."
  fi
  [ "$1" != new ] || [ "${#PASS}" -ge 12 ] || die "The passphrase needs at least 12 characters."
}
seal()   { openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass fd:3 3<<<"$PASS"; }
unseal() { openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass fd:3 3<<<"$PASS"; }
