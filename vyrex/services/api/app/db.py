"""Tiny async Postgres helper for read endpoints.

Connections come from a pool (psycopg_pool) that the app opens at startup. Every query
used to open its own connection; the API load benchmark (docs/BENCHMARKS.md, B3) failed
its p95 < 400 ms gate at 20 concurrent users with that. The pool belongs to the event loop
that opened it (uvicorn's); code running in any other loop (the unit tests call endpoints
with asyncio.run) gets a fresh connection per call, exactly as before. Pooled connections
keep the same semantics: each block commits on success and rolls back on error.
Queries against tables that don't exist yet (enrichment hasn't run) return empty rather
than 500, so the API is usable from a cold start.

`fetch`/`execute` each open their own connection and `execute` is autocommit, so
two of them can never be atomic. When several writes must land together — most
importantly a state change plus the outbox row that announces it — use
`transaction()` with `tx_fetch`/`tx_execute`.
"""
from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import psycopg
from psycopg.rows import dict_row

from .config import settings

try:
    from psycopg_pool import AsyncConnectionPool
except ImportError:          # without the package, every call opens its own connection
    AsyncConnectionPool = None

log = logging.getLogger("api.db")

_pool = None                 # opened by open_pool() in the app lifespan
_pool_loop = None            # the event loop it belongs to


async def open_pool(min_size: int | None = None, max_size: int | None = None) -> bool:
    """Open the shared connection pool in the CURRENT event loop. Returns whether a pool is
    in use. Startup does not wait for connections: they are made as requests need them."""
    global _pool, _pool_loop
    if _pool is not None:
        return True
    if AsyncConnectionPool is None:
        log.warning("psycopg_pool not installed: one connection per query")
        return False
    # Dead-peer detection. When the database container is recreated (an upgrade, `make demo`
    # after an image pin, a failover), pooled connections point at a peer that no longer
    # exists, and checking one used to hang until TCP gave up: the first request after the
    # recreate timed out (PoolTimeout, HTTP 500) and the API stayed unavailable for ~18 s.
    # Keepalives find dead IDLE connections; tcp_user_timeout fails a write to a dead peer
    # in 2 s instead of minutes.
    conn_opts = os.getenv("API_DB_CONN_OPTS", "connect_timeout=5 keepalives=1 keepalives_idle=5 "
                          "keepalives_interval=2 keepalives_count=2 tcp_user_timeout=2000")
    pool = AsyncConnectionPool(
        f"{settings.postgres_dsn} {conn_opts}", open=False, name="api",
        min_size=min_size if min_size is not None else int(os.getenv("API_DB_POOL_MIN", "2")),
        max_size=max_size if max_size is not None else int(os.getenv("API_DB_POOL_MAX", "10")),
        kwargs={"row_factory": dict_row},
        check=AsyncConnectionPool.check_connection,   # a database restart costs no failed request
        timeout=float(os.getenv("API_DB_POOL_TIMEOUT", "10")))
    await pool.open(wait=False)
    _pool, _pool_loop = pool, asyncio.get_running_loop()
    log.info("database pool open (min %d, max %d)", pool.min_size, pool.max_size)
    return True


async def close_pool() -> None:
    global _pool, _pool_loop
    pool, _pool, _pool_loop = _pool, None, None
    if pool is not None:
        await pool.close()


def pool_in_use() -> bool:
    try:
        return _pool is not None and asyncio.get_running_loop() is _pool_loop
    except RuntimeError:
        return False


@asynccontextmanager
async def _connection(autocommit: bool = False) -> AsyncIterator[psycopg.AsyncConnection]:
    """A pooled connection when this event loop owns the pool, else a fresh one.

    Either way the block commits on success and rolls back on error. `autocommit` only
    matters for a fresh connection; on a pooled one a single statement commits at the end
    of the block, which is the same outcome."""
    if pool_in_use():
        async with _pool.connection() as conn:
            yield conn
    else:
        async with await psycopg.AsyncConnection.connect(
            settings.postgres_dsn, row_factory=dict_row, autocommit=autocommit
        ) as conn:
            yield conn


async def unavailable_middleware(request, call_next):
    """"The database does not answer" as a sentence and a 503, instead of a bare 500 that reads like
    a fault in VYREX. Outermost, because the sign-in check asks the database before any route does."""
    from fastapi.responses import JSONResponse
    try:
        return await call_next(request)
    except psycopg.OperationalError as e:
        log.error("%s %s: database: %s", request.method, request.url.path, str(e).strip().splitlines()[0] if str(e).strip() else type(e).__name__)
        why = "the database is busy, try again" if getattr(e, "sqlstate", None) else "the database does not answer"
        return JSONResponse({"detail": why}, status_code=503, headers={"Retry-After": "5"})


async def fetch(query: str, params: tuple | dict = ()) -> list[dict]:
    try:
        async with _connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(query, params)
                return await cur.fetchall()
    except (psycopg.errors.UndefinedTable, psycopg.errors.UndefinedColumn):
        return []  # enrichment / risk-engine hasn't created the table/column yet


async def fetch_one(query: str, params: tuple | dict = ()) -> dict | None:
    rows = await fetch(query, params)
    return rows[0] if rows else None


async def execute(query: str, params: tuple | dict = ()) -> dict | None:
    """Run a single autocommitting write; returns the RETURNING row if any.

    One statement, one transaction. For multi-statement atomicity use `transaction()`.
    """
    async with _connection(autocommit=True) as conn:
        async with conn.cursor() as cur:
            await cur.execute(query, params)
            if cur.description:
                return await cur.fetchone()
    return None


@asynccontextmanager
async def transaction() -> AsyncIterator[psycopg.AsyncConnection]:
    """One connection, one transaction: everything inside commits or rolls back together.

    This is what makes the transactional outbox possible. An outbox row must never be
    visible unless the state change that justified it also committed — otherwise a crash
    between two autocommitting `execute()` calls either publishes an event for work that
    was rolled back, or silently drops an event for work that landed.

    Usage:
        async with db.transaction() as conn:
            row = await db.tx_execute(conn, "UPDATE ... RETURNING id", p)
            await db.tx_execute(conn, "INSERT INTO investigation_outbox ...", q)
        # both committed here, or neither

    Note psycopg3 connections are NOT autocommit by default, so the `conn.transaction()`
    block is an explicit BEGIN/COMMIT rather than a no-op; raising inside the block rolls
    back and re-raises.
    """
    async with _connection() as conn:
        async with conn.transaction():
            yield conn


async def tx_fetch(
    conn: psycopg.AsyncConnection, query: str, params: tuple | dict = ()
) -> list[dict]:
    """Read inside an open transaction.

    Unlike `fetch`, a missing table is NOT swallowed: in Postgres any error aborts the
    surrounding transaction, so returning [] would hand back a half-dead connection whose
    later statements all fail with `InFailedSqlTransaction`. Let it propagate and roll back.
    """
    async with conn.cursor() as cur:
        await cur.execute(query, params)
        return await cur.fetchall()


async def tx_execute(
    conn: psycopg.AsyncConnection, query: str, params: tuple | dict = ()
) -> dict | None:
    """Write inside an open transaction; returns the RETURNING row if any."""
    async with conn.cursor() as cur:
        await cur.execute(query, params)
        if cur.description:
            return await cur.fetchone()
    return None
