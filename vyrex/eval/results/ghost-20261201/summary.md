# Ghost benchmark: Debian 12.0 release-day + nginx/openssh, fully upgraded, nothing restarted

- Packages: 121; in use by a running process: 30
- Processes still running replaced code: nginx, perl, sleep, sshd
- On disk (what scanners see): Trivy 447, Grype 446, VYREX package view 61 CVE findings
- **Ghost CVEs still running: 166** (190 package/CVE pairs; 190 in a listening process; 2 in KEV; 22 in forecast #1's top 1%)
- Of those, reported by Trivy: 0; by Grype: 0

| CVE | Package | In memory | On disk | Processes | KEV | Forecast pct |
|---|---|---|---|---|---|---|
| CVE-2023-44487 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx | yes |  |
| CVE-2023-4911 | libc6 | 2.36-9 | 2.36-9+deb12u14 | nginx, perl, sleep, sshd | yes |  |
| CVE-2026-123633 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx |  | 1.0 |
| CVE-2024-6387 | openssh-server | 1:9.2p1-2 | 1:9.2p1-2+deb12u10 | sshd |  | 1.0 |
| CVE-2026-123007 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx |  | 1.0 |
| CVE-2026-113425 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx |  | 0.9999 |
| CVE-2026-42945 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx |  | 0.9999 |
| CVE-2026-123634 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx |  | 0.9999 |
| CVE-2026-42533 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx |  | 0.9999 |
| CVE-2026-42055 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx |  | 0.9997 |
| CVE-2025-15467 | libssl3 | 3.0.9-1 | 3.0.22-1~deb12u2 | nginx, sshd |  | 0.9997 |
| CVE-2026-15176 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx |  | 0.9994 |
| CVE-2026-97205 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx |  | 0.9994 |
| CVE-2026-123640 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx |  | 0.9993 |
| CVE-2026-125283 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx |  | 0.9992 |
| CVE-2023-38408 | openssh-server | 1:9.2p1-2 | 1:9.2p1-2+deb12u10 | sshd |  | 0.9992 |
| CVE-2026-118899 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx |  | 0.9992 |
| CVE-2026-45447 | libssl3 | 3.0.9-1 | 3.0.22-1~deb12u2 | nginx, sshd |  | 0.9983 |
| CVE-2023-48795 | openssh-server | 1:9.2p1-2 | 1:9.2p1-2+deb12u10 | sshd |  | 0.9981 |
| CVE-2026-9256 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx |  | 0.9981 |
| CVE-2026-27654 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx |  | 0.9976 |
| CVE-2024-2961 | libc6 | 2.36-9 | 2.36-9+deb12u14 | nginx, perl, sleep, sshd |  | 0.9964 |
| CVE-2025-26465 | openssh-server | 1:9.2p1-2 | 1:9.2p1-2+deb12u10 | sshd |  | 0.9958 |
| CVE-2023-6246 | libc6 | 2.36-9 | 2.36-9+deb12u14 | nginx, perl, sleep, sshd |  | 0.9957 |
| CVE-2023-50387 | libsystemd0 | 252.6-1 | 252.39-1~deb12u2 | sshd |  | 0.9823 |
| CVE-2026-34182 | libssl3 | 3.0.9-1 | 3.0.22-1~deb12u2 | nginx, sshd |  | 0.9806 |
| CVE-2024-5535 | libssl3 | 3.0.9-1 | 3.0.22-1~deb12u2 | nginx, sshd |  | 0.9781 |
| CVE-2023-28531 | openssh-server | 1:9.2p1-2 | 1:9.2p1-2+deb12u10 | sshd |  | 0.9743 |
| CVE-2023-51385 | openssh-server | 1:9.2p1-2 | 1:9.2p1-2+deb12u10 | sshd |  | 0.971 |
| CVE-2024-13176 | libssl3 | 3.0.9-1 | 3.0.22-1~deb12u2 | nginx, sshd |  | 0.9683 |
| CVE-2025-23419 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx |  | 0.9666 |
| CVE-2026-89161 | libpcre2-8-0 | 10.42-1 | 10.42-1+deb12u2 | nginx, sshd |  | 0.9659 |
| CVE-2025-69419 | libssl3 | 3.0.9-1 | 3.0.22-1~deb12u2 | nginx, sshd |  | 0.9639 |
| CVE-2026-35385 | openssh-server | 1:9.2p1-2 | 1:9.2p1-2+deb12u10 | sshd |  | 0.9638 |
| CVE-2026-63072 | libssl3 | 3.0.9-1 | 3.0.22-1~deb12u2 | nginx, sshd |  | 0.9578 |
| CVE-2024-9143 | libssl3 | 3.0.9-1 | 3.0.22-1~deb12u2 | nginx, sshd |  | 0.9572 |
| CVE-2026-31790 | libssl3 | 3.0.9-1 | 3.0.22-1~deb12u2 | nginx, sshd |  | 0.9465 |
| CVE-2025-69420 | libssl3 | 3.0.9-1 | 3.0.22-1~deb12u2 | nginx, sshd |  | 0.9431 |
| CVE-2026-75803 | libssl3 | 3.0.9-1 | 3.0.22-1~deb12u2 | nginx, sshd |  | 0.9406 |
| CVE-2026-32647 | nginx | 1.22.1-9 | 1.22.1-9+deb12u11 | nginx |  | 0.9384 |
