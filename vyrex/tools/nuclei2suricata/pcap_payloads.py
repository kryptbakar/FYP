"""Print the client->server TCP payload bytes per destination port from a pcap (debug aid).

    python pcap_payloads.py <file.pcap> <port> [<port> ...]
    python pcap_payloads.py --extract <in.pcap> <out.pcap> <port> [...]   (both directions)

Pure Python (no tshark): classic pcap, Ethernet or Linux cooked capture, IPv4, TCP.
"""
from __future__ import annotations

import struct
import sys


def payloads(path: str, ports: set[int]) -> dict[int, bytes]:
    out: dict[int, bytearray] = {p: bytearray() for p in ports}
    with open(path, "rb") as fh:
        magic = fh.read(24)
        endian = "<" if magic[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        linktype = struct.unpack(endian + "I", magic[20:24])[0]
        while True:
            hdr = fh.read(16)
            if len(hdr) < 16:
                break
            incl = struct.unpack(endian + "IIII", hdr)[2]
            pkt = fh.read(incl)
            off = 14 if linktype == 1 else 16 if linktype == 113 else 0
            ip = pkt[off:]
            if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
                continue
            ihl = (ip[0] & 15) * 4
            tcp = ip[ihl:]
            dport = struct.unpack(">H", tcp[2:4])[0]
            if dport in out:
                out[dport] += tcp[(tcp[12] >> 4) * 4:]
    return {p: bytes(b) for p, b in out.items()}


def extract(src: str, dst: str, ports: set[int]) -> int:
    """Copy every packet to or from `ports` into a new pcap (same header); returns the count."""
    n = 0
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        gh = fi.read(24)
        fo.write(gh)
        endian = "<" if gh[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        linktype = struct.unpack(endian + "I", gh[20:24])[0]
        off = 14 if linktype == 1 else 16 if linktype == 113 else 0
        while True:
            hdr = fi.read(16)
            if len(hdr) < 16:
                break
            pkt = fi.read(struct.unpack(endian + "IIII", hdr)[2])
            ip = pkt[off:]
            if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
                continue
            tcp = ip[(ip[0] & 15) * 4:]
            sport, dport = struct.unpack(">HH", tcp[:4])
            if sport in ports or dport in ports:
                fo.write(hdr + pkt)
                n += 1
    return n


if __name__ == "__main__":
    if sys.argv[1] == "--extract":
        print(extract(sys.argv[2], sys.argv[3], {int(p) for p in sys.argv[4:]}), "packets")
        raise SystemExit(0)
    for port, data in payloads(sys.argv[1], {int(p) for p in sys.argv[2:]}).items():
        print(f"===== port {port}: {len(data)} bytes")
        print(data[:1500].decode("utf-8", "replace"))
