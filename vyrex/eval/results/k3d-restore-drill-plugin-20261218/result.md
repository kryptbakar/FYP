# CNPG restore drill (2026-12-18T13:02:52Z)
k3s v1.36.4+k3s1, CNPG chart 0.30.0 (ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0), ghcr.io/cloudnative-pg/postgresql:16
backup path: Barman Cloud Plugin v0.16.0 (ObjectStore + spec.plugins; cert-manager v1.22.0)
source: soc_central snapshot, 54 tables (mirror-table data excluded), findings 1068

PASS  production manifest (Cluster, ObjectStore, ScheduledBackup) passes a server-side dry run, no warnings (got yes)
PASS  original cluster's pods are gone after the disaster (got 0)
PASS  tables whose row count differs from the pre-backup database (got 0)
PASS  findings restored (got 1068)
PASS  row written AFTER the base backup recovered from the WAL archive (got drill-20261218T130136Z)
PASS  action_audit chain identical (md5 of seq:prev:hash, rows) (got 56b54d345ab969580f7ccc3085c4a298 2)
PASS  compliance_evidence chain identical (md5 of seq:prev:hash, rows) (got 2fa27bb4c9bb3d5687ce57096077b83f 38115)
PASS  action_audit verifies (app.audit.verify_rows) (got True 2)
PASS  compliance_evidence verifies (evidence.verify_chain) (got True 38115)

Live source vs snapshot (rows written by the running system during the drill, not restore loss):
     none
RTO (delete -> restored primary Ready): 63 s
RPO: 0 for this drill (the post-backup write was recovered); bound = archive_timeout 60 s,
     measured write -> archived: 2 s (forced WAL switch)

9 passed, 0 failed
