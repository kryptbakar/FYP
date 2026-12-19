#!/bin/sh
# Run as root in the base victim VM, with the agent binary, its unit file and (optionally) the
# dev atomics in /tmp/up. Ordinary server packages, a user, a key and a shell history to find.
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq rsyslog cron at curl wget gcc make python3 net-tools iproute2 binutils zip unzip git rsync bzip2 lsof psmisc >/dev/null
systemctl mask --now systemd-journald-audit.socket 2>/dev/null || true   # no second copy of the audit log
install -m755 /tmp/up/vyrex-agent /usr/local/bin/vyrex-agent
install -m644 /tmp/up/vyrex-agent.service /etc/systemd/system/
mkdir -p /etc/vyrex /root/AtomicRedTeam/ExternalPayloads /root/.ssh
[ ! -d /tmp/up/atomics ] || cp -r /tmp/up/atomics /root/AtomicRedTeam/
id dev >/dev/null 2>&1 || useradd -m -s /bin/bash dev
printf 'ls -la\nssh admin@10.0.0.7\nmysql -u app -p\n' > /root/.bash_history
[ -f /root/.ssh/id_rsa ] || ssh-keygen -q -t rsa -N '' -f /root/.ssh/id_rsa
cat /home/*/.ssh/authorized_keys > /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys
printf 'PermitRootLogin prohibit-password\nMaxStartups 100\n' > /etc/ssh/sshd_config.d/lab.conf
systemctl restart ssh
rm -rf /tmp/up
systemctl daemon-reload; systemctl enable vyrex-agent
