# Audit-chain anchors (FR-SEC-08)

This folder is mounted **read-only** into the API at `/anchors` (development default).
In production, point `AUDIT_ANCHOR_HOST_DIR` at write-once media instead, and keep it
out of the operators' write access.

Each anchor is a pair, both produced outside VYREX's control:

- `checkpoint-<time>.json`: written by `make audit-checkpoint` (both chains' heads);
- `checkpoint-<time>.json.minisig`: the AUDITOR's signature, made on their own machine
  with `minisign -Sm` or `tools/audit-anchor/anchor.py sign`.

`/response/audit/verify` and `/compliance/evidence/verify` then check each chain against every
anchor. See `services/api/app/anchors.py`.
