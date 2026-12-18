# FR-SEC-08 (c) anchor drill on a real database (2026-12-18T20:28:14Z)

Throwaway network + Postgres 16; current repo code in `vyrex-api`. The insider is a database
superuser and holds the audit HMAC key; the auditor's key and the anchor folder are out of reach.


## A. Rewrite inside the anchored part of each chain

      auditor signed checkpoint-2026-12-18T202824Z.json over 5 + 5 records
PASS  baseline: both chains verify and agree with the checkpoint (8 records each, 3 after the anchor)
PASS  action_audit: a plain UPDATE is refused by the trigger (action_audit is append-only: UPDATE is not allowed)
PASS  compliance_evidence: a plain UPDATE is refused by the trigger (compliance_evidence is append-only: UPDATE is not allowed)
PASS  all four guard triggers present before the attack
      insider: {"table": "action_audit", "edited_seq": 2, "records_rehashed": 7}
      insider: {"table": "compliance_evidence", "edited_seq": 2, "records_rehashed": 7}
PASS  the insider put all four triggers back (nothing looks touched)
PASS  action_audit: the rewritten chain verifies ON ITS OWN (the key was used): the key alone proves nothing
PASS  action_audit: the anchor catches it: the chain differs from the auditor's checkpoint of 2026-12-18T20:28:24+00:00 at seq 5: it was rewritten after it was anchored
PASS  compliance_evidence: the rewritten chain verifies ON ITS OWN (the key was used): the key alone proves nothing
PASS  compliance_evidence: the anchor catches it: the chain differs from the auditor's checkpoint of 2026-12-18T20:28:24+00:00 at seq 5: it was rewritten after it was anchored
      auditor is then talked into signing a new checkpoint over the rewritten chains (checkpoint-2026-12-18T202836Z.json)
PASS  every anchor is checked, so the earlier one still fails both chains: a later signature cannot launder a rewrite

## B. Delete anchored records from the end (truncation)

      auditor signed checkpoint-2026-12-18T202842Z.json over 5 + 5 records
PASS  action_audit: 3 records verify on their own; the anchor catches the 2 removed: record seq 5 anchored by the auditor on 2026-12-18T20:28:42+00:00 is missing: the chain was truncated or rebuilt
PASS  compliance_evidence: 3 records verify on their own; the anchor catches the 2 removed: record seq 5 anchored by the auditor on 2026-12-18T20:28:42+00:00 is missing: the chain was truncated or rebuilt

## C. Rewrite AFTER the latest anchor (the limit, reported, not a pass condition)

      auditor signed checkpoint-2026-12-18T202851Z.json over 5 + 5 records
      NOT detected, as designed: records newer than the latest anchor rest on the key alone.
      verify reports them: records_after_latest_anchor = 3 (audit), 3 (evidence).
      With a checkpoint every day (fit (a)), this window is at most one day of records.

## D. The anchor folder is out of the API's reach

PASS  the API container cannot write into /anchors (Read-only file system; production: write-once media)

0 failure(s); drill took 44 s
