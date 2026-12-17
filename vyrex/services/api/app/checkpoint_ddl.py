"""LangGraph's Postgres checkpoint tables, created by the API rather than the orchestrator.

The orchestrator runs as the least-privilege `vyrex_orchestrator` role, which deliberately has
no CREATE on the schema (see orchestrator/main.py `make_checkpointer`). So it cannot create its
own checkpoint tables, and the API, which owns schema migration and connects as the
superuser, has to. These are the EXACT migration statements of the pinned
langgraph-checkpoint-postgres (VERSION below), applied in order and recorded in
`checkpoint_migrations` the same way the library's `setup()` does, so the library then finds
every migration already applied.

No imports, on purpose: the orchestrator's test suite loads this file by path and compares it
with the installed library (tests/test_checkpoint_ddl.py), so a version bump that changes the
DDL fails a test instead of breaking resume silently.

Found 2026-12-17: before this, the role DDL granted on these tables before they existed, the
DO block's exception handler rolled back the whole block, and the role was never created.
"""

VERSION = '3.1.3'

MIGRATIONS = [
    'CREATE TABLE IF NOT EXISTS checkpoint_migrations (\n    v INTEGER PRIMARY KEY\n);',
    "CREATE TABLE IF NOT EXISTS checkpoints (\n    thread_id TEXT NOT NULL,\n    checkpoint_ns TEXT NOT NULL DEFAULT '',\n    checkpoint_id TEXT NOT NULL,\n    parent_checkpoint_id TEXT,\n    type TEXT,\n    checkpoint JSONB NOT NULL,\n    metadata JSONB NOT NULL DEFAULT '{}',\n    PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id)\n);",
    "CREATE TABLE IF NOT EXISTS checkpoint_blobs (\n    thread_id TEXT NOT NULL,\n    checkpoint_ns TEXT NOT NULL DEFAULT '',\n    channel TEXT NOT NULL,\n    version TEXT NOT NULL,\n    type TEXT NOT NULL,\n    blob BYTEA,\n    PRIMARY KEY (thread_id, checkpoint_ns, channel, version)\n);",
    "CREATE TABLE IF NOT EXISTS checkpoint_writes (\n    thread_id TEXT NOT NULL,\n    checkpoint_ns TEXT NOT NULL DEFAULT '',\n    checkpoint_id TEXT NOT NULL,\n    task_id TEXT NOT NULL,\n    idx INTEGER NOT NULL,\n    channel TEXT NOT NULL,\n    type TEXT,\n    blob BYTEA NOT NULL,\n    PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id, task_id, idx)\n);",
    'ALTER TABLE checkpoint_blobs ALTER COLUMN blob DROP not null;',
    'SELECT 1;',
    '\n    CREATE INDEX CONCURRENTLY IF NOT EXISTS checkpoints_thread_id_idx ON checkpoints(thread_id);\n    ',
    '\n    CREATE INDEX CONCURRENTLY IF NOT EXISTS checkpoint_blobs_thread_id_idx ON checkpoint_blobs(thread_id);\n    ',
    '\n    CREATE INDEX CONCURRENTLY IF NOT EXISTS checkpoint_writes_thread_id_idx ON checkpoint_writes(thread_id);\n    ',
    "ALTER TABLE checkpoint_writes ADD COLUMN IF NOT EXISTS task_path TEXT NOT NULL DEFAULT '';",
]
