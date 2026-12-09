"""Dummy HTTP target for the D2 harness: answers 200 to anything, on many ports at once.

    python target.py --first-port 20000 --count 150

Each template is fired at its own port, so a Suricata alert's destination port says which
template's traffic set it off. The server reads one request (headers, then Content-Length
bytes of body, with a short timeout for odd framing), answers, and closes.
"""
from __future__ import annotations

import argparse
import asyncio

REPLY = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
        length = 0
        for line in head.split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                try:
                    length = int(line.split(b":", 1)[1].strip())
                except ValueError:
                    length = 0
        if 0 < length <= 10_000_000:
            await asyncio.wait_for(reader.readexactly(length), timeout=5)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError):
        pass
    try:
        writer.write(REPLY)
        await writer.drain()
    except ConnectionError:
        pass
    writer.close()


async def main(first: int, count: int) -> None:
    servers = [await asyncio.start_server(handle, "0.0.0.0", first + i, limit=1 << 20) for i in range(count)]
    print(f"listening on {first}..{first + count - 1}", flush=True)
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--first-port", type=int, default=20000)
    ap.add_argument("--count", type=int, default=150)
    a = ap.parse_args()
    asyncio.run(main(a.first_port, a.count))
