# Provenance receipts: numbers that can be checked later (D5)

**What it does.** A number in a VYREX report carries a signed receipt: which metric, its value, how many rows it came from, a hash of those rows, the version of the code and the time. Months later anyone can ask whether the number is still what was issued, and whether the data behind it has changed.

**How to run it.**

- One-time setup: `scripts/gen-certs.sh` creates `certs/receipt_signing.key` if it is missing. On Kubernetes, create the secret `soc-receipt-key` with the entry `receipt_signing.key` and set `RECEIPT_SIGNING_KEY=/keys-receipt/receipt_signing.key`.
- `GET /receipts/sets/dashboard` gives every dashboard number from one instant, with receipts. `GET /receipts/metrics` lists the numbers and the query behind each.
- `POST /receipts/verify` and `GET /reports/{id}/verify` answer `same`, `data_changed`, `tampered`, `unknown_key` or `not_recomputable`.
- Offline: `python tools/receipts/verify_receipts.py report.json --keys keys.json`. The script uses no VYREX code. `keys.json` comes from `GET /receipts/keys` and should reach the auditor by a separate, trusted route.

**Design choices.** Callers choose a metric by name and can never send SQL. A page's numbers are computed in one read-only snapshot. Receipts have their own key; the command-signing key is refused. A signed manifest binds each receipt to its place, so a genuine receipt cannot be moved under another heading. If the key is missing, a report is still issued and says that it cannot be checked.

**Key rotation.** `python -m app.receipts rotate --out <new file>` prints the setting that keeps old receipts verifiable. A receipt dated after its key was retired is rejected.

**Tests.** `pytest tests/test_receipts.py`: changed data, changed number, forged receipt, moved receipt, edited text, rotated and back-dated keys, offline check of all three report types.

**Limits.** A receipt proves what the platform computed, from which rows, and when. It does not prove the rows were true, and `data_changed` cannot tell a normal update from an improper edit. Whoever holds the receipt key can sign false numbers; the audit chain and its external anchors cover that case.
