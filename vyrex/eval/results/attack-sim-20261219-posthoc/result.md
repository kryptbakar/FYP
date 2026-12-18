# Attack simulation: 8/29 techniques detected

- Detected: **8/29 (28%)**; fit criterion >= 70%.
- The finding carried the test's own ATT&CK technique (or its parent) for 8 of them.
- Median time to detect: **29.6 s** (max 33.7 s); fit <= 300 s.
- Routine-admin baseline: 16 commands -> 0 findings (0 at medium or above).

| # | ATT&CK | Tactic | Atomic test | Detected | TTD (s) | Rules that fired | Telemetry in window |
|---|---|---|---|---|---|---|---|
| 1 | T1059.004 | execution | Shell Creation using awk command | **no** | - | - | network_flow 9, system_info 20 |
| 2 | T1140 | defense-evasion | Base64 decoding with shell utilities | **no** | - | - | network_flow 9, system_info 16 |
| 3 | T1053.003 | persistence | Cron - Add script to /etc/cron.d folder | yes | 32.5 | sigma.6c4e2f43 New Cron File Created (LOW) | fim_event 1, network_flow 9, system_info 20 |
| 4 | T1543.002 | persistence | Create Systemd Service | yes | 29.6 | sigma.7a2f4c10 Systemd Unit File Created or Modified (MEDIUM) | fim_event 1, network_flow 9, system_info 16 |
| 5 | T1098.004 | persistence | Modify SSH Authorized Keys | **no** | - | - | network_flow 9, system_info 20 |
| 6 | T1546.004 | persistence | Add command to .bashrc | yes | 19.8 | sigma.7a2f4c10 Shell Startup File Modified (LOW) | fim_event 1, network_flow 9, system_info 16 |
| 7 | T1136.001 | persistence | Create a user account on a Linux system | yes | 33.7 | sigma.7a2f4c10 Local Account Database Modified (MEDIUM) | fim_event 4, network_flow 9, system_info 20 |
| 8 | T1037.004 | persistence | rc.local | yes | 29.6 | sigma.7a2f4c10 RC or Init Script Created or Modified (MEDIUM) | fim_event 1, network_flow 9, system_info 16 |
| 9 | T1548.001 | privilege-escalation | Set a SetUID flag on file | yes | 3.8 | sigma.7a2f4c10 File Became SetUID or SetGID (HIGH) | fim_event 1, network_flow 9, system_info 20 |
| 10 | T1548.003 | privilege-escalation | Disable tty_tickets for sudo caching | yes | 19.6 | sigma.7a2f4c10 Sudoers Configuration Changed (MEDIUM) | fim_event 1, network_flow 9, system_info 16 |
| 11 | T1556.003 | credential-access | Malicious PAM rule | yes | 33.7 | sigma.7a2f4c10 PAM Configuration or Module Changed (MEDIUM) | fim_event 1, network_flow 9, system_info 20 |
| 12 | T1070.003 | defense-evasion | Clear Bash history (rm) | **no** | - | - | network_flow 9, system_info 16 |
| 13 | T1685.006 | defense-evasion | rm -rf | **no** | - | - | network_flow 9, system_info 20 |
| 14 | T1564.001 | defense-evasion | Create a hidden file in a hidden directory | **no** | - | - | network_flow 9, system_info 16 |
| 15 | T1036.005 | defense-evasion | Execute a process from a directory masquerading as the current parent directory | **no** | - | - | network_flow 9, system_info 20 |
| 16 | T1222.002 | defense-evasion | chattr - Remove immutable file attribute | **no** | - | - | network_flow 9, system_info 16 |
| 17 | T1070.006 | defense-evasion | Modify file timestamps using reference file | **no** | - | - | network_flow 9, system_info 20 |
| 18 | T1003.008 | credential-access | Access /etc/shadow (Local) | **no** | - | - | network_flow 9, system_info 16 |
| 19 | T1552.004 | credential-access | Discover Private SSH Keys | **no** | - | - | network_flow 9, system_info 20 |
| 20 | T1552.003 | credential-access | Search Through Bash History | **no** | - | - | network_flow 9, system_info 16 |
| 21 | T1087.001 | discovery | Enumerate all accounts (Local) | **no** | - | - | network_flow 9, system_info 20 |
| 22 | T1082 | discovery | List OS Information | **no** | - | - | network_flow 9, system_info 16 |
| 23 | T1033 | discovery | System Owner/User Discovery | **no** | - | - | network_flow 9, system_info 20 |
| 24 | T1046 | discovery | Port Scan | **no** | - | - | network_flow 64, process_event 48, system_info 96 |
| 25 | T1105 | command-and-control | Linux Download File and Run | **no** | - | - | network_flow 9, process_event 4, system_info 16 |
| 26 | T1071.001 | command-and-control | Malicious User Agents - Nix | **no** | - | - | network_flow 9, system_info 20 |
| 27 | T1560.001 | collection | Data Compressed - nix - gzip Single File | **no** | - | - | network_flow 9, system_info 16 |
| 28 | T1048.002 | exfiltration | Exfiltrate data in a file over HTTPS using wget | **no** | - | - | network_flow 9, system_info 20 |
| 29 | T1489 | impact | Linux - Stop service by killing process using pkill | **no** | - | - | network_flow 24, system_info 48 |
