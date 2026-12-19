# Detection measurement 2

## holdout, standard input

- Detected, any severity: **40/45 = 88.9% (95% CI 76.5 to 95.2)** of valid tests; 61/75 = 81.3% (95% CI 71.1 to 88.5) of attempted.
- Detected at MEDIUM or above: **26/45 = 57.8% (95% CI 43.3 to 71.0)**.
- Techniques: 23/25 at any severity, 15/25 at MEDIUM or above.
- Time to detect: median 8.7 s, longest 13.4 s.
- Chance level (empty windows): any 0/16 = 0.0% (95% CI 0.0 to 19.4); MEDIUM or above 0/16 = 0.0% (95% CI 0.0 to 19.4).

Missed (5):

- T1016.001 Check internet connection using ping freebsd, linux or macos
- T1049 System Network Connections Discovery via sockstat (Linux, FreeBSD)
- T1083 Nix File and Directory Discovery 2
- T1568.002 DGA Simulation (Python)
- T1572 Microsoft Dev tunnels (Linux/macOS)

Invalid, not scored (30):

- T1014 Loadable Kernel Module based Rootkit (exit 1)
- T1014 Loadable Kernel Module based Rootkit (exit 1)
- T1014 Loadable Kernel Module based Rootkit (Diamorphine) (exit 0)
- T1027.004 C compile (exit 127)
- T1027.004 CC compile (exit 127)
- T1027.004 Go compile (exit 1)
- T1040 Packet Capture Linux using tshark or tcpdump (exit 127)
- T1040 Packet Capture FreeBSD using tshark or tcpdump (exit 127)
- T1040 Packet Capture FreeBSD using /dev/bpfN with sudo (exit 1)
- T1040 Filtered Packet Capture FreeBSD using /dev/bpfN with sudo (exit 1)
- T1040 Packet Capture Linux socket AF_PACKET,SOCK_RAW with sudo (exit 1)
- T1040 Packet Capture Linux socket AF_INET,SOCK_RAW,TCP with sudo (exit 1)
- T1040 Packet Capture Linux socket AF_INET,SOCK_PACKET,UDP with sudo (exit 1)
- T1040 Packet Capture Linux socket AF_PACKET,SOCK_RAW with BPF filter for UDP with sudo (exit 1)
- T1110.001 SUDO Brute Force - Redhat (exit 0)
- T1110.001 SUDO Brute Force - FreeBSD (exit 0)
- T1110.004 SSH Credential Stuffing From Linux (exit 0)
- T1110.004 SSH Credential Stuffing From FreeBSD (exit 0)
- T1113 X Windows Capture (exit 127)
- T1113 X Windows Capture (freebsd) (exit 127)
- T1113 Capture Linux Desktop using Import Tool (exit 127)
- T1113 Capture Linux Desktop using Import Tool (freebsd) (exit 127)
- T1201 Examine password complexity policy - CentOS/RHEL 7.x (exit 1)
- T1201 Examine password complexity policy - CentOS/RHEL 6.x (exit 1)
- T1486 Encrypt files using gpg (FreeBSD/Linux) (exit 127)
- T1486 Encrypt files using 7z (FreeBSD/Linux) (exit 127)
- T1553.004 Install root CA on CentOS/RHEL (exit 127)
- T1553.004 Install root CA on FreeBSD (exit 127)
- T1571 Testing usage of uncommonly used port (exit 0)
- T1572 VSCode tunnels (Linux/macOS) (exit 0)

| ATT&CK | Test | Level | Time (s) | Rules |
|---|---|---|---|---|
| T1005 | Find and dump sqlite databases (Linux) | MEDIUM | 7.9 | lnx_auditd_file_or_folder_permissions (LOW), lnx_auditd_susp_histfile_operations (MEDIUM), proc_creation_lnx_curl_usage (LOW), proc_creation_lnx_susp_history_recon (MEDIUM), c2_download (LOW) |
| T1014 | dynamic-linker based rootkit (libprocesshider) | HIGH | 12.4 | lnx_auditd_ld_so_preload_mod (HIGH), proc_creation_lnx_susp_running_process_discovery (LOW), disc_sensitive_listing (LOW), disc_utility (LOW), persist_preload (HIGH) |
| T1016 | System Network Configuration Discovery | MEDIUM | 9.1 | lnx_auditd_system_info_discovery (LOW), lnx_auditd_user_discovery (LOW), proc_creation_lnx_remote_system_discovery (LOW), proc_creation_lnx_system_network_connections_discovery (LOW), corr_discovery_burst (MEDIUM) |
| T1016.001 | Check internet connection using ping freebsd, linux or macos | **missed** | - |  |
| T1027 | Decode base64 Data into Script | MEDIUM | 11.9 | lnx_auditd_file_or_folder_permissions (LOW), lnx_auditd_system_info_discovery (LOW), lnx_auditd_user_discovery (LOW), proc_creation_lnx_base64_decode (LOW), proc_creation_lnx_chmod_targeting_sensitive_directories (MEDIUM) |
| T1027.001 | Pad Binary to Change Hash - Linux/macOS dd | HIGH | 12.9 | lnx_auditd_binary_padding (HIGH), lnx_auditd_dd_delete_file (LOW), evade_secure_delete (MEDIUM) |
| T1027.001 | Pad Binary to Change Hash using truncate command - Linux/macOS | HIGH | 8.8 | lnx_auditd_binary_padding (HIGH), evade_pad (MEDIUM) |
| T1027.002 | Binary simply packed by UPX (linux) | MEDIUM | 3.2 | collect_stage (MEDIUM) |
| T1027.002 | Binary packed by UPX, with modified headers (linux) | MEDIUM | 7.5 | collect_stage (MEDIUM) |
| T1027.013 | Password-Protected ZIP Payload Extraction and Execution | MEDIUM | 13.0 | lnx_auditd_data_compressed (LOW), lnx_auditd_system_info_discovery (LOW), lnx_auditd_user_discovery (LOW), collect_archive_any (LOW), disc_utility (LOW) |
| T1030 | Data Transfer Size Limits | LOW | 4.0 | exfil_split (LOW) |
| T1049 | System Network Connections Discovery via ss or lsof (Linux/MacOS) | LOW | 7.1 | proc_creation_lnx_system_network_connections_discovery (LOW), disc_utility (LOW) |
| T1049 | System Network Connections Discovery FreeBSD, Linux & MacOS | LOW | 8.6 | lnx_auditd_user_discovery (LOW), proc_creation_lnx_local_account (LOW), proc_creation_lnx_system_network_connections_discovery (LOW), disc_utility (LOW) |
| T1049 | System Network Connections Discovery via sockstat (Linux, FreeBSD) | **missed** | - |  |
| T1078.003 | Create local account (Linux) | MEDIUM | 7.7 | lnx_auditd_create_account (MEDIUM), lnx_auditd_password_policy_discovery (LOW), lnx_auditd_system_info_discovery (LOW), lnx_auditd_user_discovery (LOW), disc_utility (LOW) |
| T1078.003 | Reactivate a locked/expired account (Linux) | MEDIUM | 6.9 | lnx_auditd_create_account (MEDIUM), lnx_auditd_password_policy_discovery (LOW), lnx_auditd_user_discovery (LOW), disc_utility (LOW), evade_encode (LOW) |
| T1078.003 | Reactivate a locked/expired account (FreeBSD) | MEDIUM | 11.3 | lnx_auditd_user_discovery (LOW), disc_utility (LOW), evade_encode (LOW), exec_as_user (LOW), weak-signals (MEDIUM) |
| T1078.003 | Login as nobody (Linux) | MEDIUM | 5.6 | lnx_auditd_password_policy_discovery (LOW), lnx_auditd_user_discovery (LOW), proc_creation_lnx_local_account (LOW), disc_sensitive_listing (LOW), disc_utility (LOW) |
| T1078.003 | Login as nobody (freebsd) | MEDIUM | 10.1 | lnx_auditd_password_policy_discovery (LOW), lnx_auditd_user_discovery (LOW), proc_creation_lnx_local_account (LOW), disc_sensitive_listing (LOW), disc_utility (LOW) |
| T1083 | Nix File and Directory Discovery | LOW | 4.5 | disc_files_wide (LOW) |
| T1083 | Nix File and Directory Discovery 2 | **missed** | - |  |
| T1083 | Identifying Network Shares - Linux | LOW | 7.9 | disc_utility (LOW) |
| T1110.001 | SUDO Brute Force - Debian | HIGH | 9.2 | lnx_auditd_create_account (MEDIUM), lnx_auditd_password_policy_discovery (LOW), lnx_auditd_user_discovery (LOW), proc_creation_lnx_curl_usage (LOW), proc_creation_lnx_susp_pipe_shell (MEDIUM) |
| T1124 | System Time Discovery in FreeBSD/macOS | LOW | 9.0 | disc_time (LOW) |
| T1132.001 | Base64 Encoded data. | LOW | 3.5 | proc_creation_lnx_curl_usage (LOW), c2_custom_request (LOW), c2_download (LOW), evade_encode (LOW) |
| T1132.001 | Base64 Encoded data (freebsd) | LOW | 4.9 | proc_creation_lnx_curl_usage (LOW), c2_custom_request (LOW), c2_download (LOW) |
| T1201 | Examine password complexity policy - Ubuntu | LOW | 9.6 | lnx_auditd_password_policy_discovery (LOW), disc_password_policy (LOW), disc_sensitive_listing (LOW) |
| T1201 | Examine password complexity policy - FreeBSD | LOW | 9.0 | disc_password_policy (LOW), disc_sensitive_listing (LOW) |
| T1201 | Examine password expiration policy - All Linux | LOW | 6.1 | disc_password_policy (LOW), disc_sensitive_listing (LOW) |
| T1217 | List Mozilla Firefox Bookmark Database Files on FreeBSD/Linux | MEDIUM | 10.7 | disc_browser (MEDIUM), disc_files_wide (LOW) |
| T1217 | List Google Chromium Bookmark JSON Files on FreeBSD | MEDIUM | 9.5 | disc_browser (MEDIUM), disc_files_wide (LOW) |
| T1486 | Encrypt files using ccrypt (FreeBSD/Linux) | CRITICAL | 6.4 | proc_creation_lnx_cp_passwd_or_shadow_tmp (HIGH), collect_stage (MEDIUM), disc_sensitive_listing (LOW), evade_encode (LOW), impact_encrypt (CRITICAL) |
| T1486 | Encrypt files using openssl (FreeBSD/Linux) | CRITICAL | 7.6 | disc_sensitive_listing (LOW), evade_encode (LOW), impact_encrypt (CRITICAL) |
| T1496 | FreeBSD/macOS/Linux - Simulate CPU Load with Yes | HIGH | 6.6 | impact_miner (HIGH) |
| T1553.004 | Install root CA on Debian/Ubuntu | HIGH | 6.7 | lnx_auditd_file_or_folder_permissions (LOW), lnx_auditd_password_policy_discovery (LOW), proc_creation_lnx_chmod_targeting_sensitive_directories (MEDIUM), proc_creation_lnx_install_root_certificate (LOW), proc_creation_lnx_susp_sensitive_file_access (MEDIUM) |
| T1567.004 | Exfiltrate staged file to a Discord webhook with curl (bash) | HIGH | 10.3 | proc_creation_lnx_curl_usage (LOW), proc_creation_lnx_susp_curl_fileupload (MEDIUM), c2_download (LOW), c2_download_suspicious (MEDIUM), exec_connect_interpreter (LOW) |
| T1567.004 | Exfiltrate staged data to a Slack webhook with curl (sh) | MEDIUM | 9.7 | proc_creation_lnx_curl_usage (LOW), proc_creation_lnx_susp_curl_fileupload (MEDIUM), c2_custom_request (LOW), c2_download (LOW), exec_connect_interpreter (LOW) |
| T1568.002 | DGA Simulation (Python) | **missed** | - |  |
| T1572 | Microsoft Dev tunnels (Linux/macOS) | **missed** | - |  |
| T1572 | Cloudflare tunnels (Linux/macOS) | HIGH | 12.1 | proc_creation_lnx_nohup (LOW), c2_proxy_tunnel (HIGH), evade_env_hidden (LOW), exec_unknown_connect (MEDIUM), exec_unpackaged (LOW) |
| T1572 | Install and Run frpc Reverse Proxy Client | HIGH | 10.5 | proc_creation_lnx_nohup (LOW), c2_proxy_tunnel (HIGH), evade_env_hidden (LOW) |
| T1572 | Install and Run gost Tunnel Proxy | HIGH | 9.5 | proc_creation_lnx_nohup (LOW), c2_proxy_tunnel (HIGH), evade_env_hidden (LOW) |
| T1652 | Device Driver Discovery (Linux) | LOW | 13.4 | lnx_auditd_system_info_discovery (LOW) |
| T1652 | Enumerate Kernel Driver Files (Linux) | LOW | 8.0 | lnx_auditd_system_info_discovery (LOW), lnx_auditd_user_discovery (LOW), disc_utility (LOW) |
| T1659 | MITM Proxy Injection | LOW | 4.4 | proc_creation_lnx_curl_usage (LOW), c2_custom_request (LOW), c2_download (LOW), exec_connect_interpreter (LOW) |

## holdout, sh -c

- Detected, any severity: **42/45 = 93.3% (95% CI 82.1 to 97.7)** of valid tests; 69/75 = 92.0% (95% CI 83.6 to 96.3) of attempted.
- Detected at MEDIUM or above: **30/45 = 66.7% (95% CI 52.1 to 78.6)**.
- Techniques: 23/25 at any severity, 18/25 at MEDIUM or above.
- Time to detect: median 7.8 s, longest 12.9 s.
- Chance level (empty windows): any 0/16 = 0.0% (95% CI 0.0 to 19.4); MEDIUM or above 0/16 = 0.0% (95% CI 0.0 to 19.4).

Missed (3):

- T1016.001 Check internet connection using ping freebsd, linux or macos
- T1568.002 DGA Simulation (Python)
- T1572 Microsoft Dev tunnels (Linux/macOS)

Invalid, not scored (30):

- T1014 Loadable Kernel Module based Rootkit (exit 1)
- T1014 Loadable Kernel Module based Rootkit (exit 1)
- T1014 Loadable Kernel Module based Rootkit (Diamorphine) (exit 0)
- T1027.004 C compile (exit 127)
- T1027.004 CC compile (exit 127)
- T1027.004 Go compile (exit 1)
- T1040 Packet Capture Linux using tshark or tcpdump (exit 127)
- T1040 Packet Capture FreeBSD using tshark or tcpdump (exit 127)
- T1040 Packet Capture FreeBSD using /dev/bpfN with sudo (exit 1)
- T1040 Filtered Packet Capture FreeBSD using /dev/bpfN with sudo (exit 1)
- T1040 Packet Capture Linux socket AF_PACKET,SOCK_RAW with sudo (exit 1)
- T1040 Packet Capture Linux socket AF_INET,SOCK_RAW,TCP with sudo (exit 1)
- T1040 Packet Capture Linux socket AF_INET,SOCK_PACKET,UDP with sudo (exit 1)
- T1040 Packet Capture Linux socket AF_PACKET,SOCK_RAW with BPF filter for UDP with sudo (exit 1)
- T1110.001 SUDO Brute Force - Redhat (exit 0)
- T1110.001 SUDO Brute Force - FreeBSD (exit 0)
- T1110.004 SSH Credential Stuffing From Linux (exit 0)
- T1110.004 SSH Credential Stuffing From FreeBSD (exit 0)
- T1113 X Windows Capture (exit 127)
- T1113 X Windows Capture (freebsd) (exit 127)
- T1113 Capture Linux Desktop using Import Tool (exit 127)
- T1113 Capture Linux Desktop using Import Tool (freebsd) (exit 127)
- T1201 Examine password complexity policy - CentOS/RHEL 7.x (exit 1)
- T1201 Examine password complexity policy - CentOS/RHEL 6.x (exit 1)
- T1486 Encrypt files using gpg (FreeBSD/Linux) (exit 127)
- T1486 Encrypt files using 7z (FreeBSD/Linux) (exit 127)
- T1553.004 Install root CA on CentOS/RHEL (exit 127)
- T1553.004 Install root CA on FreeBSD (exit 127)
- T1571 Testing usage of uncommonly used port (exit 0)
- T1572 VSCode tunnels (Linux/macOS) (exit 0)

| ATT&CK | Test | Level | Time (s) | Rules |
|---|---|---|---|---|
| T1005 | Find and dump sqlite databases (Linux) | MEDIUM | 7.9 | lnx_auditd_file_or_folder_permissions (LOW), lnx_auditd_susp_histfile_operations (MEDIUM), proc_creation_lnx_curl_usage (LOW), proc_creation_lnx_susp_history_recon (MEDIUM), c2_download (LOW) |
| T1014 | dynamic-linker based rootkit (libprocesshider) | HIGH | 12.5 | lnx_auditd_ld_so_preload_mod (HIGH), proc_creation_lnx_susp_running_process_discovery (LOW), disc_sensitive_listing (LOW), disc_utility (LOW), evade_hide_process (HIGH) |
| T1016 | System Network Configuration Discovery | MEDIUM | 9.1 | lnx_auditd_system_info_discovery (LOW), lnx_auditd_user_discovery (LOW), proc_creation_lnx_remote_system_discovery (LOW), proc_creation_lnx_system_network_connections_discovery (LOW), corr_discovery_burst (MEDIUM) |
| T1016.001 | Check internet connection using ping freebsd, linux or macos | **missed** | - |  |
| T1027 | Decode base64 Data into Script | MEDIUM | 11.9 | lnx_auditd_file_or_folder_permissions (LOW), lnx_auditd_system_info_discovery (LOW), lnx_auditd_user_discovery (LOW), proc_creation_lnx_base64_decode (LOW), proc_creation_lnx_chmod_targeting_sensitive_directories (MEDIUM) |
| T1027.001 | Pad Binary to Change Hash - Linux/macOS dd | HIGH | 12.9 | lnx_auditd_binary_padding (HIGH), lnx_auditd_dd_delete_file (LOW), proc_creation_lnx_susp_shell_script_exec_from_susp_location (MEDIUM), evade_pad (MEDIUM), evade_secure_delete (MEDIUM) |
| T1027.001 | Pad Binary to Change Hash using truncate command - Linux/macOS | HIGH | 8.8 | lnx_auditd_binary_padding (HIGH), proc_creation_lnx_susp_shell_script_exec_from_susp_location (MEDIUM), evade_pad (MEDIUM) |
| T1027.002 | Binary simply packed by UPX (linux) | MEDIUM | 3.2 | proc_creation_lnx_susp_shell_script_exec_from_susp_location (MEDIUM), collect_stage (MEDIUM) |
| T1027.002 | Binary packed by UPX, with modified headers (linux) | MEDIUM | 7.5 | proc_creation_lnx_susp_shell_script_exec_from_susp_location (MEDIUM), collect_stage (MEDIUM) |
| T1027.013 | Password-Protected ZIP Payload Extraction and Execution | MEDIUM | 4.8 | lnx_auditd_data_compressed (LOW), lnx_auditd_system_info_discovery (LOW), lnx_auditd_user_discovery (LOW), proc_creation_lnx_susp_shell_script_exec_from_susp_location (MEDIUM), collect_archive_any (LOW) |
| T1030 | Data Transfer Size Limits | MEDIUM | 5.9 | proc_creation_lnx_susp_shell_script_exec_from_susp_location (MEDIUM), exfil_split (LOW) |
| T1049 | System Network Connections Discovery via ss or lsof (Linux/MacOS) | LOW | 9.3 | proc_creation_lnx_bash_interactive_shell (LOW), proc_creation_lnx_system_network_connections_discovery (LOW), disc_utility (LOW) |
| T1049 | System Network Connections Discovery FreeBSD, Linux & MacOS | LOW | 10.7 | lnx_auditd_user_discovery (LOW), proc_creation_lnx_local_account (LOW), proc_creation_lnx_system_network_connections_discovery (LOW), disc_utility (LOW) |
| T1049 | System Network Connections Discovery via sockstat (Linux, FreeBSD) | LOW | 5.2 | disc_software (LOW) |
| T1078.003 | Create local account (Linux) | MEDIUM | 9.8 | lnx_auditd_create_account (MEDIUM), lnx_auditd_password_policy_discovery (LOW), lnx_auditd_system_info_discovery (LOW), lnx_auditd_user_discovery (LOW), disc_utility (LOW) |
| T1078.003 | Reactivate a locked/expired account (Linux) | MEDIUM | 9.2 | lnx_auditd_create_account (MEDIUM), lnx_auditd_password_policy_discovery (LOW), lnx_auditd_user_discovery (LOW), disc_utility (LOW), evade_encode (LOW) |
| T1078.003 | Reactivate a locked/expired account (FreeBSD) | MEDIUM | 3.5 | lnx_auditd_user_discovery (LOW), disc_utility (LOW), evade_encode (LOW), exec_as_user (LOW), persist_account (MEDIUM) |
| T1078.003 | Login as nobody (Linux) | HIGH | 7.7 | lnx_auditd_find_cred_in_files (HIGH), lnx_auditd_password_policy_discovery (LOW), lnx_auditd_user_discovery (LOW), proc_creation_lnx_local_account (LOW), disc_sensitive_listing (LOW) |
| T1078.003 | Login as nobody (freebsd) | MEDIUM | 2.1 | lnx_auditd_password_policy_discovery (LOW), lnx_auditd_user_discovery (LOW), proc_creation_lnx_local_account (LOW), disc_sensitive_listing (LOW), disc_utility (LOW) |
| T1083 | Nix File and Directory Discovery | MEDIUM | 6.5 | proc_creation_lnx_susp_shell_script_exec_from_susp_location (MEDIUM), disc_files_wide (LOW) |
| T1083 | Nix File and Directory Discovery 2 | MEDIUM | 5.6 | proc_creation_lnx_susp_shell_script_exec_from_susp_location (MEDIUM) |
| T1083 | Identifying Network Shares - Linux | LOW | 10.0 | disc_utility (LOW) |
| T1110.001 | SUDO Brute Force - Debian | HIGH | 1.5 | lnx_auditd_create_account (MEDIUM), lnx_auditd_password_policy_discovery (LOW), lnx_auditd_user_discovery (LOW), proc_creation_lnx_curl_usage (LOW), proc_creation_lnx_susp_pipe_shell (MEDIUM) |
| T1124 | System Time Discovery in FreeBSD/macOS | LOW | 11.0 | disc_time (LOW) |
| T1132.001 | Base64 Encoded data. | LOW | 5.6 | proc_creation_lnx_curl_usage (LOW), c2_custom_request (LOW), c2_download (LOW), evade_encode (LOW) |
| T1132.001 | Base64 Encoded data (freebsd) | LOW | 6.9 | proc_creation_lnx_curl_usage (LOW), c2_custom_request (LOW), c2_download (LOW) |
| T1201 | Examine password complexity policy - Ubuntu | LOW | 11.4 | lnx_auditd_password_policy_discovery (LOW), disc_password_policy (LOW), disc_sensitive_listing (LOW) |
| T1201 | Examine password complexity policy - FreeBSD | LOW | 10.9 | disc_password_policy (LOW), disc_sensitive_listing (LOW) |
| T1201 | Examine password expiration policy - All Linux | LOW | 7.9 | disc_password_policy (LOW), disc_sensitive_listing (LOW) |
| T1217 | List Mozilla Firefox Bookmark Database Files on FreeBSD/Linux | MEDIUM | 12.3 | proc_creation_lnx_susp_shell_script_exec_from_susp_location (MEDIUM), disc_browser (MEDIUM), disc_files_wide (LOW) |
| T1217 | List Google Chromium Bookmark JSON Files on FreeBSD | MEDIUM | 11.1 | proc_creation_lnx_susp_shell_script_exec_from_susp_location (MEDIUM), disc_browser (MEDIUM), disc_files_wide (LOW) |
| T1486 | Encrypt files using ccrypt (FreeBSD/Linux) | CRITICAL | 5.1 | proc_creation_lnx_cp_passwd_or_shadow_tmp (HIGH), proc_creation_lnx_susp_shell_script_exec_from_susp_location (MEDIUM), collect_stage (MEDIUM), disc_sensitive_listing (LOW), evade_encode (LOW) |
| T1486 | Encrypt files using openssl (FreeBSD/Linux) | CRITICAL | 6.4 | proc_creation_lnx_susp_shell_script_exec_from_susp_location (MEDIUM), disc_sensitive_listing (LOW), evade_encode (LOW), impact_encrypt (CRITICAL) |
| T1496 | FreeBSD/macOS/Linux - Simulate CPU Load with Yes | HIGH | 5.6 | impact_miner (HIGH) |
| T1553.004 | Install root CA on Debian/Ubuntu | HIGH | 5.2 | lnx_auditd_file_or_folder_permissions (LOW), lnx_auditd_password_policy_discovery (LOW), proc_creation_lnx_chmod_targeting_sensitive_directories (MEDIUM), proc_creation_lnx_install_root_certificate (LOW), proc_creation_lnx_susp_sensitive_file_access (MEDIUM) |
| T1567.004 | Exfiltrate staged file to a Discord webhook with curl (bash) | HIGH | 8.9 | proc_creation_lnx_curl_usage (LOW), proc_creation_lnx_susp_curl_fileupload (MEDIUM), proc_creation_lnx_susp_shell_script_exec_from_susp_location (MEDIUM), c2_download (LOW), c2_download_suspicious (MEDIUM) |
| T1567.004 | Exfiltrate staged data to a Slack webhook with curl (sh) | MEDIUM | 7.6 | proc_creation_lnx_curl_usage (LOW), proc_creation_lnx_susp_curl_fileupload (MEDIUM), proc_creation_lnx_susp_shell_script_exec_from_susp_location (MEDIUM), c2_custom_request (LOW), c2_download (LOW) |
| T1568.002 | DGA Simulation (Python) | **missed** | - |  |
| T1572 | Microsoft Dev tunnels (Linux/macOS) | **missed** | - |  |
| T1572 | Cloudflare tunnels (Linux/macOS) | HIGH | 11.3 | proc_creation_lnx_nohup (LOW), c2_proxy_tunnel (HIGH), evade_env_hidden (LOW), exec_unknown_connect (MEDIUM), exec_unpackaged (LOW) |
| T1572 | Install and Run frpc Reverse Proxy Client | HIGH | 9.2 | proc_creation_lnx_bash_interactive_shell (LOW), proc_creation_lnx_nohup (LOW), c2_proxy_tunnel (HIGH), evade_env_hidden (LOW), weak-signals (MEDIUM) |
| T1572 | Install and Run gost Tunnel Proxy | HIGH | 7.8 | proc_creation_lnx_nohup (LOW), c2_proxy_tunnel (HIGH), evade_env_hidden (LOW) |
| T1652 | Device Driver Discovery (Linux) | LOW | 12.1 | lnx_auditd_system_info_discovery (LOW) |
| T1652 | Enumerate Kernel Driver Files (Linux) | LOW | 6.6 | lnx_auditd_system_info_discovery (LOW), lnx_auditd_user_discovery (LOW), disc_utility (LOW) |
| T1659 | MITM Proxy Injection | HIGH | 4.7 | proc_creation_lnx_curl_usage (LOW), proc_creation_lnx_curl_wget_exec_tmp (HIGH), proc_creation_lnx_susp_shell_script_exec_from_susp_location (MEDIUM), c2_custom_request (LOW), c2_download (LOW) |

## caldera, standard input

- Detected, any severity: **22/29 = 75.9% (95% CI 57.9 to 87.8)** of valid tests; 22/34 = 64.7% (95% CI 47.9 to 78.5) of attempted.
- Detected at MEDIUM or above: **8/29 = 27.6% (95% CI 14.7 to 45.7)**.
- Techniques: 19/23 at any severity, 8/23 at MEDIUM or above.
- Time to detect: median 7.4 s, longest 13.1 s.
- Chance level (empty windows): any 1/7 = 14.3% (95% CI 2.6 to 51.3); MEDIUM or above 0/7 = 0.0% (95% CI 0.0 to 35.4).

Missed (7):

- T1074.001 Create local staging directory
- T1083 List Directory
- T1018 Parse SSH known_hosts
- T1083 Print Working Directory
- T1518 Check Go
- T1124 Get System Time
- T1491.001 Leave note

Invalid, not scored (5):

- T1005 Parse SSH config (exit 127)
- T1115 Copy Clipboard (exit 127)
- T1673 Enumerate VMs (exit 127)
- T1120 View printer queue (exit 127)
- T1518 Check Python (exit 127)

| ATT&CK | Test | Level | Time (s) | Rules |
|---|---|---|---|---|
| T1074.001 | Create local staging directory | **missed** | - |  |
| T1213.003 | Find Local Git Repositories | LOW | 8.0 | disc_files_wide (LOW) |
| T1552.003 | Dump bash history | MEDIUM | 7.2 | lnx_auditd_susp_histfile_operations (MEDIUM), proc_creation_lnx_susp_history_recon (MEDIUM), cred_history_cmd (MEDIUM), cred_history_read (MEDIUM) |
| T1552.004 | Find private keys | MEDIUM | 6.8 | cred_store_cmd (MEDIUM), disc_files_wide (LOW), disc_secret_search (MEDIUM) |
| T1497.003 | 1-min sleep | LOW | 11.1 | evade_delay (LOW) |
| T1070.003 | Avoid logs | MEDIUM | 5.8 | evade_history (MEDIUM) |
| T1078.003 | Create local account with admin privileges (Generated from Atomic Red Team) | MEDIUM | 10.3 | lnx_auditd_create_account (MEDIUM), lnx_auditd_password_policy_discovery (LOW), lnx_auditd_system_info_discovery (LOW), lnx_auditd_user_discovery (LOW), fim_shell_profile (LOW) |
| T1652 | Device Driver Discovery (Generated from Atomic Red Team) | LOW | 4.1 | lnx_auditd_system_info_discovery (LOW) |
| T1083 | List Directory | **missed** | - |  |
| T1069.001 | Permission Groups Discovery | LOW | 3.3 | proc_creation_lnx_local_groups (LOW), disc_utility (LOW) |
| T1018 | Parse SSH known_hosts | **missed** | - |  |
| T1049 | Find System Network Connections | LOW | 12.3 | proc_creation_lnx_system_network_connections_discovery (LOW), disc_utility (LOW) |
| T1083 | Print Working Directory | **missed** | - |  |
| T1518 | Check Chrome | MEDIUM | 10.9 | disc_browser (MEDIUM) |
| T1018 | Collect ARP details | LOW | 5.3 | proc_creation_lnx_remote_system_discovery (LOW), disc_utility (LOW) |
| T1614.001 | Discover System Language with locale (Generated from Atomic Red Team) | LOW | 9.9 | disc_utility (LOW) |
| T1518 | Check Go | **missed** | - |  |
| T1033 | Current User | LOW | 8.5 | lnx_auditd_user_discovery (LOW), disc_utility (LOW) |
| T1033 | Identify active user | LOW | 13.1 | lnx_auditd_user_discovery (LOW), disc_utility (LOW) |
| T1087.001 | Find local users | LOW | 7.6 | disc_sensitive_listing (LOW) |
| T1614.001 | Discover System Language with localectl (Generated from Atomic Red Team) | LOW | 6.9 | disc_sensitive_listing (LOW), disc_utility (LOW) |
| T1016 | Network Interface Configuration | LOW | 1.5 | lnx_auditd_password_policy_discovery (LOW), disc_utility (LOW) |
| T1201 | Password Policy | LOW | 6.1 | lnx_auditd_password_policy_discovery (LOW), disc_password_policy (LOW), disc_sensitive_listing (LOW) |
| T1016 | IP Neighbour Show | LOW | 10.7 | disc_ip_tool (LOW) |
| T1124 | Get System Time | **missed** | - |  |
| T1496.001 | Crypto (Monero) Mining | HIGH | 4.6 | c2_download (LOW), exec_connect_interpreter (LOW), impact_miner (HIGH) |
| T1491.001 | Leave note | **missed** | - |  |
| T1136.001 | Create A New Local User Account (Generated from Atomic Red Team) | MEDIUM | 11.7 | lnx_auditd_create_account (MEDIUM), persist_account (MEDIUM) |
| T1037.004 | Logon Initialization Scripts (RC Scripts) (Generated from Atomic Red Team) | MEDIUM | 6.1 | lnx_auditd_file_or_folder_permissions (LOW), lnx_auditd_password_policy_discovery (LOW), proc_creation_lnx_chmod_targeting_sensitive_directories (MEDIUM), evade_perm_change (LOW), persist_systemd (MEDIUM) |

## caldera, sh -c

- Detected, any severity: **22/29 = 75.9% (95% CI 57.9 to 87.8)** of valid tests; 22/34 = 64.7% (95% CI 47.9 to 78.5) of attempted.
- Detected at MEDIUM or above: **9/29 = 31.0% (95% CI 17.3 to 49.2)**.
- Techniques: 19/23 at any severity, 9/23 at MEDIUM or above.
- Time to detect: median 7.4 s, longest 13.1 s.
- Chance level (empty windows): any 1/7 = 14.3% (95% CI 2.6 to 51.3); MEDIUM or above 1/7 = 14.3% (95% CI 2.6 to 51.3).

Missed (7):

- T1074.001 Create local staging directory
- T1083 List Directory
- T1018 Parse SSH known_hosts
- T1083 Print Working Directory
- T1518 Check Go
- T1124 Get System Time
- T1491.001 Leave note

Invalid, not scored (5):

- T1005 Parse SSH config (exit 127)
- T1115 Copy Clipboard (exit 127)
- T1673 Enumerate VMs (exit 127)
- T1120 View printer queue (exit 127)
- T1518 Check Python (exit 127)

| ATT&CK | Test | Level | Time (s) | Rules |
|---|---|---|---|---|
| T1074.001 | Create local staging directory | **missed** | - |  |
| T1213.003 | Find Local Git Repositories | LOW | 8.1 | disc_files_wide (LOW) |
| T1552.003 | Dump bash history | MEDIUM | 7.2 | lnx_auditd_susp_histfile_operations (MEDIUM), proc_creation_lnx_susp_history_recon (MEDIUM), cred_history_cmd (MEDIUM), cred_history_read (MEDIUM) |
| T1552.004 | Find private keys | MEDIUM | 6.8 | cred_store_cmd (MEDIUM), disc_files_wide (LOW), disc_secret_search (MEDIUM) |
| T1497.003 | 1-min sleep | LOW | 11.1 | evade_delay (LOW) |
| T1070.003 | Avoid logs | MEDIUM | 5.8 | lnx_auditd_susp_histfile_operations (MEDIUM), evade_history (MEDIUM) |
| T1078.003 | Create local account with admin privileges (Generated from Atomic Red Team) | MEDIUM | 10.3 | lnx_auditd_create_account (MEDIUM), lnx_auditd_password_policy_discovery (LOW), lnx_auditd_system_info_discovery (LOW), lnx_auditd_user_discovery (LOW), disc_utility (LOW) |
| T1652 | Device Driver Discovery (Generated from Atomic Red Team) | LOW | 4.1 | lnx_auditd_system_info_discovery (LOW) |
| T1083 | List Directory | **missed** | - |  |
| T1069.001 | Permission Groups Discovery | LOW | 3.3 | proc_creation_lnx_local_groups (LOW), disc_utility (LOW) |
| T1018 | Parse SSH known_hosts | **missed** | - |  |
| T1049 | Find System Network Connections | LOW | 12.3 | proc_creation_lnx_system_network_connections_discovery (LOW), disc_utility (LOW) |
| T1083 | Print Working Directory | **missed** | - |  |
| T1518 | Check Chrome | MEDIUM | 10.8 | disc_browser (MEDIUM) |
| T1018 | Collect ARP details | LOW | 5.3 | proc_creation_lnx_remote_system_discovery (LOW), disc_utility (LOW) |
| T1614.001 | Discover System Language with locale (Generated from Atomic Red Team) | LOW | 9.9 | disc_utility (LOW) |
| T1518 | Check Go | **missed** | - |  |
| T1033 | Current User | LOW | 8.4 | lnx_auditd_user_discovery (LOW), disc_utility (LOW) |
| T1033 | Identify active user | LOW | 13.1 | lnx_auditd_user_discovery (LOW), disc_utility (LOW) |
| T1087.001 | Find local users | LOW | 7.6 | disc_sensitive_listing (LOW) |
| T1614.001 | Discover System Language with localectl (Generated from Atomic Red Team) | LOW | 6.9 | disc_sensitive_listing (LOW), disc_utility (LOW) |
| T1016 | Network Interface Configuration | LOW | 1.5 | lnx_auditd_password_policy_discovery (LOW), disc_utility (LOW) |
| T1201 | Password Policy | MEDIUM | 6.1 | lnx_auditd_password_policy_discovery (LOW), disc_password_policy (LOW), disc_sensitive_listing (LOW), weak-signals (MEDIUM) |
| T1016 | IP Neighbour Show | LOW | 10.7 | disc_ip_tool (LOW) |
| T1124 | Get System Time | **missed** | - |  |
| T1496.001 | Crypto (Monero) Mining | HIGH | 4.6 | c2_download (LOW), exec_connect_interpreter (LOW), impact_miner (HIGH) |
| T1491.001 | Leave note | **missed** | - |  |
| T1136.001 | Create A New Local User Account (Generated from Atomic Red Team) | MEDIUM | 11.7 | lnx_auditd_create_account (MEDIUM), persist_account (MEDIUM) |
| T1037.004 | Logon Initialization Scripts (RC Scripts) (Generated from Atomic Red Team) | MEDIUM | 6.1 | lnx_auditd_file_or_folder_permissions (LOW), lnx_auditd_password_policy_discovery (LOW), proc_creation_lnx_chmod_targeting_sensitive_directories (MEDIUM), evade_perm_change (LOW), persist_systemd (MEDIUM) |

## benign-holdout

- False alarms at MEDIUM or above: **14/427 = 3.3% (95% CI 2.0 to 5.4)** of benign commands; any severity 142/427 = 33.3% (95% CI 29.0 to 37.9).

## holdout, standard input, the test seen before the freeze (A1)

- Detected, any severity: **1/1 = 100.0% (95% CI 20.7 to 100.0)** of valid tests; 1/1 = 100.0% (95% CI 20.7 to 100.0) of attempted.
- Detected at MEDIUM or above: **1/1 = 100.0% (95% CI 20.7 to 100.0)**.
- Techniques: 1/1 at any severity, 1/1 at MEDIUM or above.
- Time to detect: median 6.9 s, longest 6.9 s.

Missed (0):


Invalid, not scored (0):


| ATT&CK | Test | Level | Time (s) | Rules |
|---|---|---|---|---|
| T1001.002 | Execute Embedded Script in Image via Steganography | MEDIUM | 6.9 | proc_creation_lnx_base64_decode (LOW), evade_encode (LOW), exec_bare_shell (LOW), exec_decode (MEDIUM) |

## holdout, sh -c, the test seen before the freeze (A1)

- Detected, any severity: **1/1 = 100.0% (95% CI 20.7 to 100.0)** of valid tests; 1/1 = 100.0% (95% CI 20.7 to 100.0) of attempted.
- Detected at MEDIUM or above: **1/1 = 100.0% (95% CI 20.7 to 100.0)**.
- Techniques: 1/1 at any severity, 1/1 at MEDIUM or above.
- Time to detect: median 6.9 s, longest 6.9 s.

Missed (0):


Invalid, not scored (0):


| ATT&CK | Test | Level | Time (s) | Rules |
|---|---|---|---|---|
| T1001.002 | Execute Embedded Script in Image via Steganography | HIGH | 6.9 | proc_creation_lnx_base64_decode (LOW), proc_creation_lnx_base64_execution (MEDIUM), proc_creation_lnx_susp_pipe_shell (MEDIUM), evade_encode (LOW), exec_bare_shell (LOW) |

## caldera, standard input, only technique families absent from dev

- Detected, any severity: **8/12 = 66.7% (95% CI 39.1 to 86.2)** of valid tests; 8/15 = 53.3% (95% CI 30.1 to 75.2) of attempted.
- Detected at MEDIUM or above: **2/12 = 16.7% (95% CI 4.7 to 44.8)**.
- Techniques: 7/10 at any severity, 2/10 at MEDIUM or above.
- Time to detect: median 7.0 s, longest 12.3 s.
- Chance level (empty windows): any 1/7 = 14.3% (95% CI 2.6 to 51.3); MEDIUM or above 0/7 = 0.0% (95% CI 0.0 to 35.4).

Missed (4):

- T1083 List Directory
- T1083 Print Working Directory
- T1124 Get System Time
- T1491.001 Leave note

Invalid, not scored (3):

- T1005 Parse SSH config (exit 127)
- T1673 Enumerate VMs (exit 127)
- T1120 View printer queue (exit 127)

| ATT&CK | Test | Level | Time (s) | Rules |
|---|---|---|---|---|
| T1213.003 | Find Local Git Repositories | LOW | 8.0 | disc_files_wide (LOW) |
| T1078.003 | Create local account with admin privileges (Generated from Atomic Red Team) | MEDIUM | 10.3 | lnx_auditd_create_account (MEDIUM), lnx_auditd_password_policy_discovery (LOW), lnx_auditd_system_info_discovery (LOW), lnx_auditd_user_discovery (LOW), fim_shell_profile (LOW) |
| T1652 | Device Driver Discovery (Generated from Atomic Red Team) | LOW | 4.1 | lnx_auditd_system_info_discovery (LOW) |
| T1083 | List Directory | **missed** | - |  |
| T1049 | Find System Network Connections | LOW | 12.3 | proc_creation_lnx_system_network_connections_discovery (LOW), disc_utility (LOW) |
| T1083 | Print Working Directory | **missed** | - |  |
| T1016 | Network Interface Configuration | LOW | 1.5 | lnx_auditd_password_policy_discovery (LOW), disc_utility (LOW) |
| T1201 | Password Policy | LOW | 6.1 | lnx_auditd_password_policy_discovery (LOW), disc_password_policy (LOW), disc_sensitive_listing (LOW) |
| T1016 | IP Neighbour Show | LOW | 10.7 | disc_ip_tool (LOW) |
| T1124 | Get System Time | **missed** | - |  |
| T1496.001 | Crypto (Monero) Mining | HIGH | 4.6 | c2_download (LOW), exec_connect_interpreter (LOW), impact_miner (HIGH) |
| T1491.001 | Leave note | **missed** | - |  |

## caldera, sh -c, only technique families absent from dev

- Detected, any severity: **8/12 = 66.7% (95% CI 39.1 to 86.2)** of valid tests; 8/15 = 53.3% (95% CI 30.1 to 75.2) of attempted.
- Detected at MEDIUM or above: **3/12 = 25.0% (95% CI 8.9 to 53.2)**.
- Techniques: 7/10 at any severity, 3/10 at MEDIUM or above.
- Time to detect: median 7.1 s, longest 12.3 s.
- Chance level (empty windows): any 1/7 = 14.3% (95% CI 2.6 to 51.3); MEDIUM or above 1/7 = 14.3% (95% CI 2.6 to 51.3).

Missed (4):

- T1083 List Directory
- T1083 Print Working Directory
- T1124 Get System Time
- T1491.001 Leave note

Invalid, not scored (3):

- T1005 Parse SSH config (exit 127)
- T1673 Enumerate VMs (exit 127)
- T1120 View printer queue (exit 127)

| ATT&CK | Test | Level | Time (s) | Rules |
|---|---|---|---|---|
| T1213.003 | Find Local Git Repositories | LOW | 8.1 | disc_files_wide (LOW) |
| T1078.003 | Create local account with admin privileges (Generated from Atomic Red Team) | MEDIUM | 10.3 | lnx_auditd_create_account (MEDIUM), lnx_auditd_password_policy_discovery (LOW), lnx_auditd_system_info_discovery (LOW), lnx_auditd_user_discovery (LOW), disc_utility (LOW) |
| T1652 | Device Driver Discovery (Generated from Atomic Red Team) | LOW | 4.1 | lnx_auditd_system_info_discovery (LOW) |
| T1083 | List Directory | **missed** | - |  |
| T1049 | Find System Network Connections | LOW | 12.3 | proc_creation_lnx_system_network_connections_discovery (LOW), disc_utility (LOW) |
| T1083 | Print Working Directory | **missed** | - |  |
| T1016 | Network Interface Configuration | LOW | 1.5 | lnx_auditd_password_policy_discovery (LOW), disc_utility (LOW) |
| T1201 | Password Policy | MEDIUM | 6.1 | lnx_auditd_password_policy_discovery (LOW), disc_password_policy (LOW), disc_sensitive_listing (LOW), weak-signals (MEDIUM) |
| T1016 | IP Neighbour Show | LOW | 10.7 | disc_ip_tool (LOW) |
| T1124 | Get System Time | **missed** | - |  |
| T1496.001 | Crypto (Monero) Mining | HIGH | 4.6 | c2_download (LOW), exec_connect_interpreter (LOW), impact_miner (HIGH) |
| T1491.001 | Leave note | **missed** | - |  |
