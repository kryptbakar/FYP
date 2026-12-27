"""The one way out of a sealed site leads to Slack and nowhere else."""
from __future__ import annotations

import asyncio

import pytest

from app import slackgate as G


@pytest.mark.parametrize("line", ["CONNECT slack.com:443 HTTP/1.1", "CONNECT wss-primary.slack.com:443 HTTP/1.1", "CONNECT SLACK.com:443 HTTP/1.1"])
def test_slack_may_pass(line):
    assert G.refused(line) is None


@pytest.mark.parametrize("line", ["CONNECT example.org:443 HTTP/1.1", "CONNECT slack.com.evil.org:443 HTTP/1.1", "CONNECT evilslack.com:443 HTTP/1.1", "CONNECT a.b.slack.com:443 HTTP/1.1", "CONNECT slack.com:80 HTTP/1.1",
                                  "CONNECT slack.com HTTP/1.1", "GET http://slack.com/ HTTP/1.1", "CONNECT 1.1.1.1:443 HTTP/1.1", "CONNECT slack.com\n:443 HTTP/1.1", "CONNECT slack.com:443", ""])
def test_nothing_else_may(line):
    assert G.refused(line)


async def through(first: bytes, connect) -> bytes:
    server = await asyncio.start_server(lambda r, w: G.one(r, w, connect), "127.0.0.1", 0)
    r, w = await asyncio.open_connection(*server.sockets[0].getsockname()[:2])
    w.write(first)
    out = await asyncio.wait_for(r.read(200), 5)
    w.close()
    server.close()
    return out


def test_a_name_that_leads_inside_is_refused_and_a_silent_slack_is_an_error():
    async def inside(host, port):
        s = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        return await asyncio.open_connection(*s.sockets[0].getsockname()[:2])

    async def away(host, port):
        raise OSError("no route")
    ask = b"CONNECT slack.com:443 HTTP/1.1\r\n\r\n"
    assert b" 403 " in asyncio.run(through(ask, inside)) and b" 502 " in asyncio.run(through(ask, away))
    assert b" 403 " in asyncio.run(through(b"CONNECT example.org:443 HTTP/1.1\r\n\r\n", away))


def test_the_listening_connection_works_through_the_gate(monkeypatch):
    """The library VYREX listens with asks the gate the way the gate expects."""
    from websockets.asyncio.client import connect as ws_connect
    from websockets.asyncio.server import serve
    monkeypatch.setattr(G, "refused", lambda line: None if line.startswith("CONNECT wss-primary.slack.com:") else "no")
    monkeypatch.setattr(G, "outside", lambda a: True)

    async def go():
        async def slack(ws):
            await ws.send("hello")
            assert await ws.recv() == "ack"
            await ws.send("good")
        async with serve(slack, "127.0.0.1", 0) as s:
            port = s.sockets[0].getsockname()[1]
            gate = await asyncio.start_server(lambda r, w: G.one(r, w, lambda h, p: asyncio.open_connection("127.0.0.1", port)), "127.0.0.1", 0)
            async with ws_connect("ws://wss-primary.slack.com/link", proxy=f"http://127.0.0.1:{gate.sockets[0].getsockname()[1]}") as ws:
                assert await ws.recv() == "hello"
                await ws.send("ack")
                assert await ws.recv() == "good"
            gate.close()
    asyncio.run(asyncio.wait_for(go(), 10))
