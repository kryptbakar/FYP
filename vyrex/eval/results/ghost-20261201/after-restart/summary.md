# Ghost benchmark: Debian 12.0 release-day + nginx/openssh, fully upgraded, nothing restarted

- Packages: 121; in use by a running process: 30
- Processes still running replaced code: perl, sleep
- On disk (what scanners see): Trivy 447, Grype 446, VYREX package view 61 CVE findings
- **Ghost CVEs still running: 37** (37 package/CVE pairs; 37 in a listening process; 1 in KEV; 2 in forecast #1's top 1%)
- Of those, reported by Trivy: 0; by Grype: 0

| CVE | Package | In memory | On disk | Processes | KEV | Forecast pct |
|---|---|---|---|---|---|---|
| CVE-2023-4911 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep | yes |  |
| CVE-2024-2961 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.9964 |
| CVE-2023-6246 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.9957 |
| CVE-2023-6780 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.8959 |
| CVE-2025-4802 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.889 |
| CVE-2026-0915 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.8849 |
| CVE-2026-57433 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.8793 |
| CVE-2026-8376 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.8742 |
| CVE-2023-31484 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.8472 |
| CVE-2026-42496 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.8443 |
| CVE-2026-0861 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.8124 |
| CVE-2026-13221 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.8106 |
| CVE-2024-56406 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.8031 |
| CVE-2023-6779 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.8008 |
| CVE-2024-33599 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.7807 |
| CVE-2026-42497 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.7514 |
| CVE-2023-47038 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.7325 |
| CVE-2023-4527 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.7124 |
| CVE-2023-4806 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.712 |
| CVE-2026-57432 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.7115 |
| CVE-2025-15281 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.7069 |
| CVE-2024-33602 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.6807 |
| CVE-2026-12087 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.6618 |
| CVE-2026-4437 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.6385 |
| CVE-2026-4438 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.5883 |
| CVE-2026-4046 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.5533 |
| CVE-2024-33600 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.5255 |
| CVE-2026-48962 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.4909 |
| CVE-2024-33601 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.4279 |
| CVE-2026-7017 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.4242 |
| CVE-2026-48959 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.3262 |
| CVE-2026-19487 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.32 |
| CVE-2025-40909 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.3198 |
| CVE-2026-7010 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.2742 |
| CVE-2025-0395 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.2715 |
| CVE-2025-15649 | perl-base | 5.36.0-7 | 5.36.0-7+deb12u4 | perl |  | 0.2435 |
| CVE-2025-8058 | libc6 | 2.36-9 | 2.36-9+deb12u14 | perl, sleep |  | 0.0484 |
