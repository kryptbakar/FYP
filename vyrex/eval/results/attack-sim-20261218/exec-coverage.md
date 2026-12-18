# Exec coverage (counterfactual): 20/29 with complete process telemetry

- Measured end to end on the laptop (poll mode): 6/29.
- Process rules on the strace record of each test (what the agent's netlink source reports on a lab VM): 15/29.
- Either: **20/29 (69%)**; with the test's own technique (or parent): 14.
- Baseline under the same tracing: 5 of 16 routine commands flagged, 0 at medium or above.

| # | ATT&CK | Atomic test | Programs started | Measured | Process rules on the exec record |
|---|---|---|---|---|---|
| 1 | T1059.004 | Shell Creation using awk command | 4 | no | sigma.8c1a5675 Suspicious Invocation of Shell via AWK - Linux (HIGH) T1059 |
| 2 | T1140 | Base64 decoding with shell utilities | 13 | no | sigma.e2072cab Decode Base64 Encoded Text (LOW) T1027 |
| 3 | T1053.003 | Cron - Add script to /etc/cron.d folder | 1 | yes | **none** |
| 4 | T1543.002 | Create Systemd Service | 1 | yes | **none** |
| 5 | T1098.004 | Modify SSH Authorized Keys | 2 | no | **none** |
| 6 | T1546.004 | Add command to .bashrc | 1 | yes | **none** |
| 7 | T1136.001 | Create a user account on a Linux system | 2 | yes | **none** |
| 8 | T1037.004 | rc.local | 12 | yes | sigma.42df45e7 System Information Discovery (INFO) T1082<br>sigma.6419afd1 Chmod Targeting Sensitive Directories (MEDIUM) T1222.002 |
| 9 | T1548.001 | Set a SetUID flag on file | 7 | no | sigma.6419afd1 Chmod Targeting Sensitive Directories (MEDIUM) T1222.002 |
| 10 | T1548.003 | Disable tty_tickets for sudo caching | 5 | no | **none** |
| 11 | T1556.003 | Malicious PAM rule | 3 | yes | **none** |
| 12 | T1070.003 | Clear Bash history (rm) | 2 | no | sigma.1182f3b3 History File Deletion (HIGH) T1565.001<br>sigma.30aed7b6 File Deletion (INFO) T1070.004 |
| 13 | T1685.006 | rm -rf | 3 | no | sigma.30aed7b6 File Deletion (INFO) T1070.004<br>sigma.80915f59 Linux Logs Clearing Attempts (MEDIUM) T1685.006 |
| 14 | T1564.001 | Create a hidden file in a hidden directory | 2 | no | **none** |
| 15 | T1036.005 | Execute a process from a directory masquerading as the current parent directory | 5 | no | **none** |
| 16 | T1222.002 | chattr - Remove immutable file attribute | 2 | no | sigma.34979410 Remove Immutable File Attribute (MEDIUM) T1222.002 |
| 17 | T1070.006 | Modify file timestamps using reference file | 3 | no | **none** |
| 18 | T1003.008 | Access /etc/shadow (Local) | 4 | no | sigma.b45e3d6f Local System Accounts Discovery - Linux (LOW) T1087.001 |
| 19 | T1552.004 | Discover Private SSH Keys | 2 | no | sigma.d3feb4ee File and Directory Discovery - Linux (INFO) T1083 |
| 20 | T1552.003 | Search Through Bash History | 3 | no | sigma.d7821ff1 Print History File Contents (MEDIUM) T1592.004 |
| 21 | T1087.001 | Enumerate all accounts (Local) | 3 | no | sigma.b45e3d6f Local System Accounts Discovery - Linux (LOW) T1087.001 |
| 22 | T1082 | List OS Information | 6 | no | sigma.42df45e7 System Information Discovery (INFO) T1082 |
| 23 | T1033 | System Owner/User Discovery | 4 | no | sigma.4c519226 System Network Connections Discovery - Linux (LOW) T1049 |
| 24 | T1046 | Port Scan | 1 | no | **none** |
| 25 | T1105 | Linux Download File and Run | 4 | no | sigma.ea34fb97 Curl Usage on Linux (LOW) T1105 |
| 26 | T1071.001 | Malicious User Agents - Nix | 5 | no | sigma.b86d356d Suspicious Curl Change User Agents - Linux (MEDIUM) T1071.001<br>sigma.ea34fb97 Curl Usage on Linux (LOW) T1105 |
| 27 | T1560.001 | Data Compressed - nix - gzip Single File | 2 | no | **none** |
| 28 | T1048.002 | Exfiltrate data in a file over HTTPS using wget | 2 | no | **none** |
| 29 | T1489 | Linux - Stop service by killing process using pkill | 3 | no | **none** |

Baseline commands flagged under complete process telemetry:

- df -h; free -m; uptime: sigma.42df45e7 System Information Discovery (INFO) T1082
- curl -s -o /dev/null http://{attacker_ip}:8000/health || true: sigma.ea34fb97 Curl Usage on Linux (LOW) T1105
- crontab -l >/dev/null 2>&1 || true: sigma.403ed92c Crontab Enumeration (LOW) T1007
- id; hostname; date: sigma.42df45e7 System Information Discovery (INFO) T1082, sigma.b45e3d6f Local System Accounts Discovery - Linux (LOW) T1087.001
- find /srv -name '*.conf' -type f: sigma.d3feb4ee File and Directory Discovery - Linux (INFO) T1083
