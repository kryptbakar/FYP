"""The way from a sealed site to its own mail server, and to nothing else (docker-compose.airgap.mail.yml).

    MAILGATE="25=10.0.5.25:25 993=10.0.5.25:993" python -m app.mailgate
    python -m app.mailgate --check          # says where it leads, for `make airgap-verify`

The closed network has no route out, not even to a server in the next room. This program has a leg
outside and passes a connection on one port to one fixed address. The other side cannot ask for
another address, and an address on the internet is refused when it starts. TLS runs from VYREX to the
mail server, so this program cannot read a message; it holds no password and no data.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import re
import sys

log = logging.getLogger("mailgate")
MAX_OPEN, IDLE_S = 20, 300
_open = 0


def ways(text: str) -> dict[int, tuple[str, int]]:
    """{port here: (address, port there)}. Raises ValueError with a reason for anything that is not a server of this site."""
    out: dict[int, tuple[str, int]] = {}
    for w in text.split():
        m = re.fullmatch(r"(\d{1,5})=\[?([0-9A-Fa-f:.]+?)\]?:(\d{1,5})", w)
        if not m or not (0 < int(m[1]) < 65536 and 0 < int(m[3]) < 65536):
            raise ValueError(f"{w} does not read like 25=10.0.5.25:25 (a number, not a name)")
        ip = ipaddress.ip_address(m[2])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            raise ValueError(f"{ip} is not an address of a server at this site")
        if out.setdefault(int(m[1]), (str(ip), int(m[3]))) != (str(ip), int(m[3])):
            raise ValueError(f"port {m[1]} leads to two servers")
    if not out:
        raise ValueError("MAILGATE is empty")
    return out


async def _pump(a: asyncio.StreamReader, b: asyncio.StreamWriter) -> None:
    try:
        while data := await asyncio.wait_for(a.read(65536), IDLE_S):
            b.write(data)
            await b.drain()
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        b.close()


async def one(r: asyncio.StreamReader, w: asyncio.StreamWriter, to: tuple[str, int]) -> None:
    global _open
    _open += 1
    try:
        if _open > MAX_OPEN:
            log.warning("refused: too many connections")
            return
        out_r, out_w = await asyncio.wait_for(asyncio.open_connection(*to), 10)
        await asyncio.gather(_pump(r, out_w), _pump(out_r, w))
    except (OSError, asyncio.TimeoutError) as e:
        log.warning("%s:%d does not answer (%s)", *to, type(e).__name__)
    finally:
        _open -= 1
        w.close()


async def main() -> None:
    servers = [await asyncio.start_server(lambda r, w, to=to: one(r, w, to), "0.0.0.0", port) for port, to in ways(os.getenv("MAILGATE", "")).items()]
    log.info("open to %s, closed for everything else", ", ".join(f"{a}:{p}" for a, p in ways(os.getenv("MAILGATE", "")).values()))
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s", stream=sys.stdout)
    try:
        if "--check" in sys.argv:
            print("INSIDE", *sorted({f"{a}:{p}" for a, p in ways(os.getenv("MAILGATE", "")).values()}))
        else:
            asyncio.run(main())
    except ValueError as e:
        sys.exit(f"mailgate: {e}")
