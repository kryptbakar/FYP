"""The one way out of a sealed site, and it leads to Slack only (docker-compose.airgap.slack.yml).

    python -m app.slackgate            # listens on 8080 inside the closed network

A program asks "CONNECT slack.com:443" and gets a plain tunnel; the TLS inside it runs from VYREX to
Slack, so this gate cannot read a message. Every other name, port or method is refused and written
down. It has no database, no token and no file of VYREX.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import re
import sys

log = logging.getLogger("slackgate")
# slack.com for the calls, wss-*.slack.com for the connection VYREX listens on.
ALLOWED = re.compile(r"^(?:[a-z0-9-]{1,63}\.)?slack\.com$")
MAX_OPEN, IDLE_S = 20, 600


def refused(line: str) -> str | None:
    """Why this request may not pass, or None."""
    p = line.split()
    if len(p) != 3 or p[0] != "CONNECT":
        return "only CONNECT is possible here"
    host, _, port = p[1].rpartition(":")
    if port != "443":
        return "only port 443"
    if not ALLOWED.fullmatch(host.lower()):
        return f"{re.sub(r'[^A-Za-z0-9.:-]', '?', host)[:80]} is not Slack"
    return None


def outside(address: str) -> bool:
    return ipaddress.ip_address(address.split("%")[0]).is_global


async def _pump(a: asyncio.StreamReader, b: asyncio.StreamWriter) -> None:
    try:
        while data := await asyncio.wait_for(a.read(65536), IDLE_S):
            b.write(data)
            await b.drain()
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        b.close()


_open = 0


async def one(r: asyncio.StreamReader, w: asyncio.StreamWriter, connect=asyncio.open_connection) -> None:
    global _open
    _open += 1
    try:
        head = (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 10)).decode("latin-1")
        line = head.split("\r\n")[0]
        why = refused(line) or ("too many connections" if _open > MAX_OPEN else None)
        if why:
            log.warning("refused: %s", why)
            w.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        host = line.split()[1].rpartition(":")[0]
        try:
            out_r, out_w = await asyncio.wait_for(connect(host, 443), 10)
        except (OSError, asyncio.TimeoutError):
            w.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            return
        # A name server that answers with an address of this site must not turn the gate inwards.
        if not outside(out_w.get_extra_info("peername")[0]):
            log.warning("refused: %s leads to an address inside", host)
            out_w.close()
            w.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        w.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await w.drain()
        await asyncio.gather(_pump(r, out_w), _pump(out_r, w))
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        pass
    finally:
        _open -= 1
        w.close()


async def main() -> None:
    server = await asyncio.start_server(one, "0.0.0.0", int(os.getenv("GATE_PORT") or 8080), limit=8192)
    log.info("open for Slack, closed for everything else")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s", stream=sys.stdout)
    asyncio.run(main())
