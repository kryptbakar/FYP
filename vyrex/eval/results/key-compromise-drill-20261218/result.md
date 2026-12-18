# FR-SEC-07 (c) key-compromise drill, laptop rehearsal (2026-12-18T16:49:39Z)

Throwaway network + Postgres; current repo code in `vyrex-api`. Runbook: docs/runbooks/KEY-COMPROMISE.md.


## 1. Normal operation: both chains written under k0 and anchored by the auditor

      auditor signed checkpoint-2026-12-18T164947Z.json
PASS  both chains verify and agree with the auditor's checkpoint (4 + 4 records)
PASS  agent-001 enrolled; its credential is accepted

## 2. Incident: k0 (the audit HMAC key) and agent-001's host are compromised

PASS  first check: both chains still agree with the last signed checkpoint (no rewrite before it)
      records after the latest anchor (exposure window, protected only by the stolen key): audit 0, evidence 0

## 3. Re-key the audit chains (writers stopped; app.audit_keys rotate)

PASS  rotate: k0 retired at audit seq 4, evidence seq 4
PASS  rotation file is 0600 and no secret was printed
PASS  after restart both writers sign with k1; history under k0 still verifies (4 k0 + 3 k1 per chain)

## 4. Re-anchor

      auditor signed checkpoint-2026-12-18T164955Z.json
PASS  both chains re-anchored: 2 checkpoints agree, 0 records after the latest

## 5. Re-enrol agent-001: new credential (the host-side re-key is step 7)

PASS  new credential accepted
PASS  old credential refused (invalid agent credential)
      incident declared -> chains re-keyed, re-anchored and agent re-credentialed: 9 s (scripted; the lab run adds human steps)

## 6. The attacker uses the stolen k0

PASS  a record correctly signed with the stolen k0, appended after the rotation, is refused: record under retired key k0 beyond its pinned boundary (seq 4)
PASS  the other chain is unaffected

## 7. Agent side: out-of-band re-key of the host (agent/packaging/rekey-agent.sh)

PASS  rekey-agent.sh, no network: 20 passed, 0 failed
PASS  agent code: an attacker-added key survives the in-band rollover, and is refused after the re-key

0 failure(s); drill took 30 s
