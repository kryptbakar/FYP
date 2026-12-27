#!/bin/sh
# Every DOOR_<port>=<host>:<port> becomes one way in; " proxy" behind it tells the program who called
# (PROXY protocol). Nothing else is let through, and nothing at all is let out.
set -eu
die() { echo "door: $*" >&2; exit 1; }

OUTER="$(ip -4 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)"
[ -n "$OUTER" ] || die "there is no outside network, so nobody could come in"

# 1. The wall, before the door opens. Outwards only answers to a connection that came in; the sealed
#    network behind is free. Without the wall the door does not open.
{
  echo 'table inet door {'
  echo '  chain out { type filter hook output priority 0; policy drop;'
  echo "    oifname != \"$OUTER\" accept"
  echo "    oifname \"$OUTER\" ct direction reply ct state established accept"
  echo '  }'
  echo '  chain through { type filter hook forward priority 0; policy drop; }'
  echo '}'
} > /tmp/wall.nft
nft delete table inet door 2>/dev/null || true
nft -f /tmp/wall.nft || die "the firewall could not be set (it needs NET_ADMIN)"

# 2. The door.
{
  echo 'worker_processes 1; pid /tmp/nginx.pid; error_log stderr warn;'
  echo 'events { worker_connections 4096; }'
  echo 'stream {'
  echo '  resolver 127.0.0.11 valid=5s ipv6=off;'                  # a restarted program has a new address
  echo '  access_log off;'                                         # the programs behind it log who called
  env | sed -n 's/^DOOR_\([0-9][0-9]*\)=\(.*\)$/\1 \2/p' | sort -n | while read -r port to how; do
    echo "$to" | grep -Eq '^[a-z0-9.-]+:[0-9]+$' || { echo "door: DOOR_$port is not host:port" >&2; continue; }
    echo "  server { listen $port; set \$to_$port $to; proxy_pass \$to_$port; proxy_connect_timeout 5s; proxy_timeout 1h; $([ "$how" = proxy ] && echo 'proxy_protocol on;') }"
    echo "door: $port leads to $to" >&2
  done
  echo '}'
  echo 'http { access_log off;'
  for t in client_body proxy fastcgi uwsgi scgi; do echo "  ${t}_temp_path /tmp/$t;"; done
  echo '  server { listen 127.0.0.1:9900; location / { return 200 "open\n"; } } }'
} > /tmp/nginx.conf
grep -q 'listen [0-9]*; set' /tmp/nginx.conf || die "no DOOR_<port> is set"

# 3. As an ordinary user: it can no longer change the wall.
exec su-exec nginx:nginx nginx -e stderr -c /tmp/nginx.conf -g 'daemon off;'
