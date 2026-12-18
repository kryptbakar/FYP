#!/bin/bash
# Victim start-up: sshd for the attacker's key, a lived-in host (logs, shell history, cron),
# and the VYREX agent shipping to the simulation's ingest edge over mutual TLS.
set -euo pipefail
mkdir -p /root/.ssh /run/sshd && chmod 700 /root/.ssh
install -m 600 /keys/attacker.pub /root/.ssh/authorized_keys
ssh-keygen -A >/dev/null
printf 'PermitRootLogin prohibit-password\nPasswordAuthentication no\n' > /etc/ssh/sshd_config.d/sim.conf
touch /var/log/messages /var/log/security /var/log/auth.log
printf 'ls -la\nssh admin@10.0.0.7\nmysql -u app -p\n' > /root/.bash_history
mkdir -p /var/spool/cron/crontabs && touch /var/spool/cron/root
/usr/sbin/cron
/usr/local/bin/vyrex-agent >/var/log/vyrex-agent.log 2>&1 &
exec /usr/sbin/sshd -D -e
