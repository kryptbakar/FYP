"""The gate to the site's own mail server leads there and nowhere else."""
from __future__ import annotations

import asyncio

import pytest

from app import mailgate as G


def test_a_server_of_this_site():
    assert G.ways("25=10.0.5.25:25 993=192.168.1.9:993") == {25: ("10.0.5.25", 25), 993: ("192.168.1.9", 993)}
    assert G.ways("25=10.0.5.25:25 25=10.0.5.25:25") == {25: ("10.0.5.25", 25)}


@pytest.mark.parametrize("text", ["", "25=8.8.8.8:25", "25=mail.site.example:25", "25=127.0.0.1:25", "25=169.254.169.254:80", "25=0.0.0.0:25", "25=::ffff:8.8.8.8:25", "0=10.0.0.1:25", "25=10.0.0.1:99999",
                                  "25=10.0.0.1:25 25=10.0.0.2:25", "25=10.0.0.1:25 80=1.1.1.1:80", "25=224.0.0.1:25", "10.0.0.1:25"])
def test_anything_else_does_not_start(text):
    with pytest.raises(ValueError):
        G.ways(text)


def test_it_passes_both_ways_and_a_silent_server_closes():
    async def go():
        async def server(r, w):
            w.write(b"220 hello\r\n" + await r.readline())
            await w.drain()
            w.close()
        s = await asyncio.start_server(server, "127.0.0.1", 0)
        to = s.sockets[0].getsockname()[:2]
        async def ask(target):
            g = await asyncio.start_server(lambda r, w: G.one(r, w, target), "127.0.0.1", 0)
            r, w = await asyncio.open_connection(*g.sockets[0].getsockname()[:2])
            w.write(b"EHLO x\r\n")
            out = await asyncio.wait_for(r.read(), 5)
            w.close()
            g.close()
            return out
        assert await ask(to) == b"220 hello\r\nEHLO x\r\n"
        s.close()
        assert await ask(("127.0.0.1", 1)) == b""
    asyncio.run(go())
