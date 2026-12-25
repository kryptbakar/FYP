# Sneakernet threat sharing: compare indicators without showing them (C4)

**What it does.** Two air-gapped organisations find out which attacker addresses, domains and file hashes they have both seen, by carrying one file each way. Neither learns the other's remaining indicators.

**How to run it.** Once: each site runs `python tools/psi/sneakernet.py keygen --home <private folder>`, the two exchange `site.pub` in person and compare fingerprints, and each sets `SHARING_SITE_PUBKEY` to its own key. Then:

1. Site A exports `GET /sharing/indicators` and runs `request`. The file goes to B.
2. Site B runs `respond`. The answer goes back to A.
3. Site A runs `open` and sees the matches.
4. Optional: `open --out` also writes a confirmation, so B learns the matches when the next courier travels (`confirm`).

Each step writes a signed record. `POST /sharing/records` puts it in the audit chain, and matching findings then show "also seen at another organisation" (`GET /findings/{id}/also-seen`). No risk score changes.

**How it works.** Each indicator is hashed to a point on the P-256 curve and blinded with a secret made for this exchange. B multiplies by its own secret and returns the result with tags of its own list. A removes its blinding and looks for equal tags. This is a known construction (2HashDH oblivious PRF); all curve arithmetic is OpenSSL's.

**Why not swap hashes.** There are about four billion IPv4 addresses. A list of plain hashes can be reversed by trying them all. Here a guess can be tested only with B's secret, which is deleted after the answer is written.

**What each side learns.**

| | Site A (asks) | Site B (answers) |
|---|---|---|
| The other's list size | only the next power of two, at least 1,024 | only the next power of two, at least 1,024 |
| Matching indicators | yes | only if A sends the confirmation |
| Other indicators | no | no |

**Measured** on a laptop with generated domains (`tools/psi/measured-20261225.json`). All matches were correct.

| Indicators at each site | Request | Answer | Total computing |
|---|---|---|---|
| 1,000 | 33 KB | 49 KB | 0.2 s |
| 10,000 | 0.5 MB | 0.8 MB | 1.1 s |
| 100,000 | 4.2 MB | 6.3 MB | 6.1 s |

The limit is 131,072 per exchange, on purpose (see below). One million was not run.

**Limits.** The design assumes a partner that follows the protocol but is curious. A dishonest partner can put guesses in its list and learn which of them match; the size cap, one answer per request, the pinned partner key and the audit entry limit and record that, but do not prevent it. A dishonest B can also answer falsely, and A cannot tell. A match says the partner listed the indicator, not when or how reliably it was seen. Two sites with the same public feed match without a shared attacker, so only indicators observed at the site are exported. It has not been reviewed by a cryptographer.
