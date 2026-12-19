# Detection measurement 2

## rta

- Detected, any severity: **28/59 = 47.5% (95% CI 35.3 to 60.0)** of valid tests; 53/85 = 62.4% (95% CI 51.7 to 71.9) of attempted.
- Detected at MEDIUM or above: **20/59 = 33.9% (95% CI 23.1 to 46.6)**.
- Techniques: 17/32 at any severity, 13/32 at MEDIUM or above.
- Time to detect: median 7.5 s, longest 11.7 s.
- Chance level (empty windows): any 0/17 = 0.0% (95% CI 0.0 to 18.4); MEDIUM or above 0/17 = 0.0% (95% CI 0.0 to 18.4).

Missed (31):

- T1105 script 4
- T1071 script 6
- T1071 script 7
- T1498 script 8
- T1078 script 12
- T1565 script 13
- T1557 script 14
- T1016 script 15
- T1095 script 16
- T1190 script 17
- T1095 script 35
- T1021 script 43
- T1133 script 47
- T1071 script 51
- T1219 script 55
- T1110 script 58
- T1110 script 59
- T1190 script 63
- T1189 script 64
- T1071 script 65
- T1565.001 script 66
- T1039 script 68
- T1486 script 69
- T1190 script 73
- T1087 script 74
- T1110 script 75
- T1133 script 76
- T1190 script 77
- T1190 script 78
- T1190 script 79
- T1557 script 85

Invalid, not scored (26):

- none script 2 (exit 1)
- T1059 script 9 (exit 1)
- T1203 script 18 (exit 1)
- T1564 script 19 (exit 1)
- T1071 script 20 (exit 1)
- T1027 script 23 (exit 1)
- T1203 script 25 (exit 1)
- T1059 script 26 (exit 1)
- T1059 script 27 (exit 1)
- T1059 script 29 (exit 1)
- T1059 script 30 (exit 1)
- T1059 script 31 (exit 1)
- T1105 script 32 (exit 1)
- T1496 script 33 (exit 1)
- T1546 script 36 (exit 1)
- T1037 script 37 (exit 1)
- T1547 script 38 (exit 1)
- T1037 script 39 (exit 1)
- T1546 script 40 (exit 1)
- T1543 script 41 (exit 1)
- T1059 script 45 (exit 1)
- T1059 script 46 (exit 1)
- none script 57 (exit 1)
- T1574 script 82 (exit 1)
- T1071 script 83 (exit 1)
- T1068 script 84 (exit 1)

| ATT&CK | Test | Level | Time (s) | Rules |
|---|---|---|---|---|
| T1071 | script 1 | MEDIUM | 10.4 | c2_listener (MEDIUM) |
| T1071 | script 3 | MEDIUM | 8.9 | c2_listener (MEDIUM), evade_encode (LOW), exec_connect_interpreter (LOW) |
| T1105 | script 4 | **missed** | - |  |
| T1071 | script 5 | LOW | 7.5 | evade_encode (LOW) |
| T1071 | script 6 | **missed** | - |  |
| T1071 | script 7 | **missed** | - |  |
| T1498 | script 8 | **missed** | - |  |
| T1036 | script 10 | MEDIUM | 4.4 | lnx_auditd_user_discovery (LOW), disc_utility (LOW), exec_tmp_program (MEDIUM) |
| T1562 | script 11 | LOW | 3.8 | disc_ip_tool (LOW) |
| T1078 | script 12 | **missed** | - |  |
| T1565 | script 13 | **missed** | - |  |
| T1557 | script 14 | **missed** | - |  |
| T1016 | script 15 | **missed** | - |  |
| T1095 | script 16 | **missed** | - |  |
| T1190 | script 17 | **missed** | - |  |
| T1059 | script 21 | HIGH | 4.6 | lnx_auditd_user_discovery (LOW), proc_creation_lnx_env_shell_invocation (HIGH), disc_utility (LOW) |
| T1190 | script 22 | MEDIUM | 9.3 | c2_listener (MEDIUM), exec_connect_interpreter (LOW) |
| T1210 | script 24 | LOW | 8.0 | exec_connect_interpreter (LOW) |
| T1203 | script 28 | CRITICAL | 10.8 | lnx_auditd_file_or_folder_permissions (LOW), net_connection_lnx_back_connect_shell_dev (CRITICAL), proc_creation_lnx_chmod_targeting_sensitive_directories (MEDIUM), c2_raw_connect (MEDIUM), evade_perm_change (LOW) |
| T1037 | script 34 | CRITICAL | 7.7 | lnx_auditd_file_or_folder_permissions (LOW), net_connection_lnx_back_connect_shell_dev (CRITICAL), proc_creation_lnx_chmod_targeting_sensitive_directories (MEDIUM), c2_raw_connect (MEDIUM), evade_perm_change (LOW) |
| T1095 | script 35 | **missed** | - |  |
| T1071 | script 42 | LOW | 8.5 | exec_connect_interpreter (LOW) |
| T1021 | script 43 | **missed** | - |  |
| T1059 | script 44 | CRITICAL | 7.5 | net_connection_lnx_back_connect_shell_dev (CRITICAL), c2_raw_connect (MEDIUM), exec_reverse_shell (HIGH), exec_shell_escape (MEDIUM) |
| T1133 | script 47 | **missed** | - |  |
| T1190 | script 48 | LOW | 10.3 | exec_connect_interpreter (LOW) |
| T1036 | script 49 | MEDIUM | 11.7 | proc_creation_lnx_susp_shell_script_exec_from_susp_location (MEDIUM), exec_tmp_program (MEDIUM) |
| T1190 | script 50 | LOW | 6.3 | exec_connect_interpreter (LOW) |
| T1071 | script 51 | **missed** | - |  |
| T1071 | script 52 | CRITICAL | 4.1 | net_connection_lnx_back_connect_shell_dev (CRITICAL), c2_raw_connect (MEDIUM), exec_tmp_program (MEDIUM) |
| T1059 | script 53 | MEDIUM | 8.6 | lnx_auditd_file_or_folder_permissions (LOW), proc_creation_lnx_chmod_targeting_sensitive_directories (MEDIUM), evade_perm_change (LOW), evade_perm_wide (MEDIUM), exec_tmp_program (MEDIUM) |
| T1543 | script 54 | HIGH | 3.2 | lnx_auditd_file_or_folder_permissions (LOW), lnx_auditd_susp_exe_folders (MEDIUM), proc_creation_lnx_bash_interactive_shell (LOW), proc_creation_lnx_chmod_targeting_sensitive_directories (MEDIUM), proc_creation_lnx_susp_execution_tmp_folder (MEDIUM) |
| T1219 | script 55 | **missed** | - |  |
| T1219 | script 56 | LOW | 6.9 | exec_connect_interpreter (LOW) |
| T1110 | script 58 | **missed** | - |  |
| T1110 | script 59 | **missed** | - |  |
| T1485 | script 60 | MEDIUM | 10.8 | c2_listener (MEDIUM), exec_connect_interpreter (LOW) |
| T1059.007 | script 61 | MEDIUM | 10.0 | c2_listener (MEDIUM), exec_connect_interpreter (LOW) |
| T1485 | script 62 | MEDIUM | 4.4 | c2_listener (MEDIUM), exec_connect_interpreter (LOW) |
| T1190 | script 63 | **missed** | - |  |
| T1189 | script 64 | **missed** | - |  |
| T1071 | script 65 | **missed** | - |  |
| T1565.001 | script 66 | **missed** | - |  |
| T1505.001 | script 67 | MEDIUM | 11.0 | c2_listener (MEDIUM), exec_connect_interpreter (LOW) |
| T1039 | script 68 | **missed** | - |  |
| T1486 | script 69 | **missed** | - |  |
| T1059.004 | script 70 | MEDIUM | 3.7 | c2_listener (MEDIUM), exec_connect_interpreter (LOW) |
| T1053 | script 71 | MEDIUM | 2.9 | c2_listener (MEDIUM), exec_connect_interpreter (LOW) |
| T1098 | script 72 | LOW | 7.3 | exec_connect_interpreter (LOW) |
| T1190 | script 73 | **missed** | - |  |
| T1087 | script 74 | **missed** | - |  |
| T1110 | script 75 | **missed** | - |  |
| T1133 | script 76 | **missed** | - |  |
| T1190 | script 77 | **missed** | - |  |
| T1190 | script 78 | **missed** | - |  |
| T1190 | script 79 | **missed** | - |  |
| T1499 | script 80 | MEDIUM | 6.7 | c2_listener (MEDIUM), exec_connect_interpreter (LOW) |
| T1071 | script 81 | MEDIUM | 3.0 | c2_listener (MEDIUM), disc_ip_tool (LOW), evade_encode (LOW), exec_connect_interpreter (LOW), weak-signals (MEDIUM) |
| T1557 | script 85 | **missed** | - |  |

## benign-fresh

- False alarms at MEDIUM or above: **10/767 = 1.3% (95% CI 0.7 to 2.4)** of benign commands; any severity 248/767 = 32.3% (95% CI 29.1 to 35.7).

## rta, only technique families absent from dev

- Detected, any severity: **9/34 = 26.5% (95% CI 14.6 to 43.1)** of valid tests; 16/41 = 39.0% (95% CI 25.7 to 54.3) of attempted.
- Detected at MEDIUM or above: **4/34 = 11.8% (95% CI 4.7 to 26.6)**.
- Techniques: 7/20 at any severity, 4/20 at MEDIUM or above.
- Time to detect: median 8.0 s, longest 11.0 s.
- Chance level (empty windows): any 0/17 = 0.0% (95% CI 0.0 to 18.4); MEDIUM or above 0/17 = 0.0% (95% CI 0.0 to 18.4).

Missed (25):

- T1498 script 8
- T1078 script 12
- T1565 script 13
- T1557 script 14
- T1016 script 15
- T1095 script 16
- T1190 script 17
- T1095 script 35
- T1021 script 43
- T1133 script 47
- T1219 script 55
- T1110 script 58
- T1110 script 59
- T1190 script 63
- T1189 script 64
- T1565.001 script 66
- T1039 script 68
- T1486 script 69
- T1190 script 73
- T1110 script 75
- T1133 script 76
- T1190 script 77
- T1190 script 78
- T1190 script 79
- T1557 script 85

Invalid, not scored (7):

- none script 2 (exit 1)
- T1203 script 18 (exit 1)
- T1027 script 23 (exit 1)
- T1203 script 25 (exit 1)
- T1496 script 33 (exit 1)
- none script 57 (exit 1)
- T1068 script 84 (exit 1)

| ATT&CK | Test | Level | Time (s) | Rules |
|---|---|---|---|---|
| T1498 | script 8 | **missed** | - |  |
| T1562 | script 11 | LOW | 3.8 | disc_ip_tool (LOW) |
| T1078 | script 12 | **missed** | - |  |
| T1565 | script 13 | **missed** | - |  |
| T1557 | script 14 | **missed** | - |  |
| T1016 | script 15 | **missed** | - |  |
| T1095 | script 16 | **missed** | - |  |
| T1190 | script 17 | **missed** | - |  |
| T1190 | script 22 | MEDIUM | 9.3 | c2_listener (MEDIUM), exec_connect_interpreter (LOW) |
| T1210 | script 24 | LOW | 8.0 | exec_connect_interpreter (LOW) |
| T1203 | script 28 | CRITICAL | 10.8 | lnx_auditd_file_or_folder_permissions (LOW), net_connection_lnx_back_connect_shell_dev (CRITICAL), proc_creation_lnx_chmod_targeting_sensitive_directories (MEDIUM), c2_raw_connect (MEDIUM), evade_perm_change (LOW) |
| T1095 | script 35 | **missed** | - |  |
| T1021 | script 43 | **missed** | - |  |
| T1133 | script 47 | **missed** | - |  |
| T1190 | script 48 | LOW | 10.3 | exec_connect_interpreter (LOW) |
| T1190 | script 50 | LOW | 6.3 | exec_connect_interpreter (LOW) |
| T1219 | script 55 | **missed** | - |  |
| T1219 | script 56 | LOW | 6.9 | exec_connect_interpreter (LOW) |
| T1110 | script 58 | **missed** | - |  |
| T1110 | script 59 | **missed** | - |  |
| T1190 | script 63 | **missed** | - |  |
| T1189 | script 64 | **missed** | - |  |
| T1565.001 | script 66 | **missed** | - |  |
| T1505.001 | script 67 | MEDIUM | 11.0 | c2_listener (MEDIUM), exec_connect_interpreter (LOW) |
| T1039 | script 68 | **missed** | - |  |
| T1486 | script 69 | **missed** | - |  |
| T1190 | script 73 | **missed** | - |  |
| T1110 | script 75 | **missed** | - |  |
| T1133 | script 76 | **missed** | - |  |
| T1190 | script 77 | **missed** | - |  |
| T1190 | script 78 | **missed** | - |  |
| T1190 | script 79 | **missed** | - |  |
| T1499 | script 80 | MEDIUM | 6.7 | c2_listener (MEDIUM), exec_connect_interpreter (LOW) |
| T1557 | script 85 | **missed** | - |  |
