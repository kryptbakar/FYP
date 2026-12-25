#!/usr/bin/env bash
# Two facts about the server that a config file cannot prove. Reads only.
#   host-checks.sh encryption   are the volumes on an encrypted disk? (NFR-SEC-04 c)
#   host-checks.sh time         is the clock kept by a time source, and how far off is it? (NFR-SEC-05 a)
set -uo pipefail
case "${1:-}" in
encryption)
  root=$(docker info -f '{{.DockerRootDir}}') || exit 2
  src=$(findmnt -no SOURCE -T "$root" | sed 's/\[.*//')
  chain=$(lsblk -nso NAME,TYPE "$src") || { echo "encrypted=unknown: $src is not a block device"; exit 2; }
  echo "volumes: $root on $src"; echo "$chain"
  if echo "$chain" | grep -qw crypt; then echo "encrypted=1"; else echo "encrypted=0"; exit 1; fi
  if swapon --noheadings --show=NAME | while read -r s; do lsblk -nso TYPE "$s" 2>/dev/null | grep -qw crypt || echo open; done | grep -q open
  then echo "swap_encrypted=0 (memory can reach the disk in the clear)"; exit 1; else echo "swap_encrypted=1 (or no swap)"; fi ;;
time)
  timedatectl show -p NTPSynchronized --value | grep -qx yes && echo "synced=1" || { echo "synced=0"; exit 1; }
  if command -v chronyc >/dev/null; then
    chronyc -n sources
    chronyc tracking | awk '/^System time/ {printf "offset_ms=%.3f\n", $4*1000}'
  else timedatectl timesync-status 2>/dev/null | sed -n 's/^ *Server: /server=/p; s/^ *Offset: /offset=/p'; fi ;;
*) sed -n 2,4p "$0"; exit 2 ;;
esac
