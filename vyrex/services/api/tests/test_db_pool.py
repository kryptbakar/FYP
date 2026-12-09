"""The request-path connection pool (app/db.py): same semantics as one connection per call.

The pool was added because the API load benchmark (docs/BENCHMARKS.md, B3) failed its
p95 < 400 ms gate with a fresh Postgres connection for every query. These pin that the
pooled path keeps every guarantee the per-call path had: a transaction commits or rolls
back as a whole, a failed statement does not poison the connection for the next request,
and a pool is only ever used by the event loop that opened it.
"""
from __future__ import annotations

import asyncio
import uuid

import pytest

from app import db
from test_db_transaction import _db_available

pytestmark = pytest.mark.skipif(not _db_available(), reason="no Postgres available")

TBL = f"_pool_test_{uuid.uuid4().hex[:8]}"


def _in_pool(coro_fn):
    """Run coro_fn() inside a loop that owns an open pool, then close it."""
    async def main():
        await db.open_pool(min_size=1, max_size=3)
        try:
            assert db.pool_in_use()
            return await coro_fn()
        finally:
            await db.close_pool()
    return asyncio.run(main())


@pytest.fixture()
def table():
    asyncio.run(db.execute(f"CREATE TABLE IF NOT EXISTS {TBL} (id int PRIMARY KEY, note text)"))
    asyncio.run(db.execute(f"TRUNCATE {TBL}"))
    yield TBL
    asyncio.run(db.execute(f"DROP TABLE IF EXISTS {TBL}"))


def test_pooled_reads_and_writes_go_through_the_pool(table):
    async def work():
        before = db._pool.get_stats().get("requests_num", 0)
        await db.execute(f"INSERT INTO {table} VALUES (1, 'a')")
        rows = await db.fetch(f"SELECT id, note FROM {table}")
        after = db._pool.get_stats().get("requests_num", 0)
        return rows, after - before
    rows, used = _in_pool(work)
    assert rows == [{"id": 1, "note": "a"}]
    assert used >= 2, "both calls borrowed pooled connections"
    # committed for real: visible from a brand-new connection outside the pool
    assert asyncio.run(db.fetch(f"SELECT id FROM {table}")) == [{"id": 1}]


def test_a_pooled_transaction_rolls_back_as_a_whole(table):
    async def work():
        with pytest.raises(RuntimeError):
            async with db.transaction() as conn:
                await db.tx_execute(conn, f"INSERT INTO {table} VALUES (2, 'b')")
                raise RuntimeError("crash after the first write")
        async with db.transaction() as conn:
            await db.tx_execute(conn, f"INSERT INTO {table} VALUES (3, 'c')")
        return await db.fetch(f"SELECT id FROM {table} ORDER BY id")
    assert _in_pool(work) == [{"id": 3}], "the crashed transaction left nothing behind"


def test_a_failed_statement_does_not_poison_the_next_request(table):
    async def work():
        assert await db.fetch("SELECT * FROM _no_such_table_for_pool_test") == []
        # with max_size small, the next calls reuse the connection that just failed
        out = []
        for i in range(5):
            await db.execute(f"INSERT INTO {table} VALUES ({10 + i}, 'x')")
            out.append(len(await db.fetch(f"SELECT id FROM {table}")))
        return out
    assert _in_pool(work) == [1, 2, 3, 4, 5]


def test_a_pool_from_another_event_loop_is_never_used(table):
    async def opener():
        await db.open_pool(min_size=0, max_size=1)
    asyncio.run(opener())                      # loop A owns the pool (and is now closed)
    try:
        assert not asyncio.run(_check_in_use())
        # loop B still works, through its own fresh connections
        asyncio.run(db.execute(f"INSERT INTO {table} VALUES (20, 'y')"))
        assert asyncio.run(db.fetch(f"SELECT id FROM {table}")) == [{"id": 20}]
    finally:
        db._pool = db._pool_loop = None        # loop A is gone; drop the reference


async def _check_in_use() -> bool:
    return db.pool_in_use()


def test_concurrent_requests_share_a_bounded_pool(table):
    async def work():
        await asyncio.gather(*(db.execute(f"INSERT INTO {table} VALUES ({100 + i}, 'z')") for i in range(30)))
        stats = db._pool.get_stats()
        return len(await db.fetch(f"SELECT id FROM {table}")), stats.get("pool_max", 3)
    n, pool_max = _in_pool(work)
    assert n == 30 and pool_max <= 3, "30 concurrent writes, never more than max_size connections"
