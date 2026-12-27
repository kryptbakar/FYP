"""The analyst's tools that need the server: machine readings, port scan, e-mail check, log check.

The port scan goes to private addresses only. Nothing here contacts the internet.
"""
from __future__ import annotations

import asyncio
import errno
import ipaddress
import os
import platform
import shutil
import socket
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from fastapi import APIRouter
from pydantic import BaseModel, Field

from .. import db, known, logcheck, mailcheck
from ..config import settings

router = APIRouter(tags=["toolkit"])


# ───────────────────────────── node vitals (stdlib /proc) ────────────────────
def _read(path: str) -> str:
    try:
        with open(path, "r") as f:
            return f.read()
    except Exception:
        return ""


def _cpu_lines() -> dict:
    """Map of cpu-id -> (idle, total) jiffies from /proc/stat."""
    out = {}
    for line in _read("/proc/stat").splitlines():
        if not line.startswith("cpu"):
            continue
        parts = line.split()
        label = parts[0]
        try:
            nums = [float(x) for x in parts[1:]]
        except ValueError:
            continue
        idle = nums[3] + (nums[4] if len(nums) > 4 else 0.0)
        out[label] = (idle, sum(nums))
    return out


def _bytes_h(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024.0:
            return f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} PB"


def _uptime_h(seconds: float) -> str:
    days, rem = divmod(int(seconds), 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    parts.append(f"{mins}m")
    return " ".join(parts)


@router.get("/node/vitals")
def node_vitals() -> dict:
    # CPU% via two /proc/stat samples (overall + per-core)
    s1 = _cpu_lines()
    time.sleep(0.15)
    s2 = _cpu_lines()

    def pct(label: str):
        if label not in s1 or label not in s2:
            return None
        i1, t1 = s1[label]
        i2, t2 = s2[label]
        dt = t2 - t1
        if dt <= 0:
            return None
        return round((1.0 - (i2 - i1) / dt) * 100.0, 1)

    total_pct = pct("cpu")
    per_core = [pct(k) for k in sorted(s1) if k != "cpu" and k.startswith("cpu")]

    # memory
    mem = {}
    for line in _read("/proc/meminfo").splitlines():
        k, _, v = line.partition(":")
        mem[k.strip()] = v.strip()

    def kb(key: str) -> int:
        try:
            return int(mem.get(key, "0").split()[0])
        except Exception:
            return 0

    mt, ma = kb("MemTotal"), kb("MemAvailable")
    mem_total, mem_used = mt * 1024, (mt - ma) * 1024
    mem_pct = round((mt - ma) / mt * 100.0, 1) if mt else None
    swt, swf = kb("SwapTotal"), kb("SwapFree")
    swap_pct = round((swt - swf) / swt * 100.0, 1) if swt else 0.0

    # uptime + load
    up = _read("/proc/uptime").split()
    uptime_s = float(up[0]) if up else 0.0
    la = _read("/proc/loadavg").split()
    load = [float(x) for x in la[:3]] if len(la) >= 3 else [0.0, 0.0, 0.0]

    # disk (root fs of the container)
    du = shutil.disk_usage("/")

    return {
        "os": {
            "system": platform.system(),
            "node": socket.gethostname(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "boot_time": datetime.fromtimestamp(time.time() - uptime_s, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "uptime": _uptime_h(uptime_s),
            "note": "VYREX appliance node (API container) — read from /proc, nothing egresses",
        },
        "cpu": {
            "logical": os.cpu_count() or len(per_core) or 1,
            "total_pct": total_pct,
            "per_core": per_core,
            "load1": load[0], "load5": load[1], "load15": load[2],
        },
        "ram": {
            "total": mem_total, "used": mem_used, "percent": mem_pct,
            "total_h": _bytes_h(mem_total), "used_h": _bytes_h(mem_used),
            "swap_percent": swap_pct, "swap_total_h": _bytes_h(swt * 1024),
        },
        "disk": {
            "total": du.total, "used": du.used, "free": du.free,
            "percent": round(du.used / du.total * 100.0, 1) if du.total else None,
            "total_h": _bytes_h(du.total), "used_h": _bytes_h(du.used), "free_h": _bytes_h(du.free),
        },
        "captured": datetime.now(timezone.utc).isoformat(),
    }


# ───────────────────────────── port scanner (range-guarded) ──────────────────
_SERVICE = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3", 111: "RPC",
    123: "NTP", 135: "MSRPC", 137: "NetBIOS", 139: "NetBIOS-SSN", 143: "IMAP",
    161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog",
    587: "SMTP-sub", 636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS",
    1194: "OpenVPN", 1433: "MSSQL", 1521: "OracleDB", 1723: "PPTP", 2049: "NFS",
    2181: "ZooKeeper", 2375: "Docker", 3000: "Dev-HTTP", 3306: "MySQL", 3389: "RDP",
    4444: "Metasploit", 5000: "Dev-HTTP", 5432: "PostgreSQL", 5900: "VNC",
    5985: "WinRM", 5986: "WinRM-SSL", 6379: "Redis", 6443: "K8s-API", 8080: "HTTP-alt",
    8443: "HTTPS-alt", 8888: "Jupyter", 9200: "Elasticsearch", 9418: "Git",
    27017: "MongoDB", 27018: "MongoDB",
}
_QUICK = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 587, 993, 995, 3306, 3389, 5432, 6379, 8080, 8443, 9200]
_ATTACK = [21, 23, 25, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8080, 8443, 9200, 27017, 4444, 2375]
_TOP100 = [7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 144,
           179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990,
           993, 995, 1080, 1099, 1194, 1433, 1521, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2181, 2375,
           3000, 3128, 3306, 3389, 3986, 4444, 4899, 5000, 5009, 5051, 5101, 5190, 5357, 5432, 5631, 5666, 5800,
           5900, 5985, 5986, 6000, 6001, 6379, 6443, 7070, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9200, 9418,
           9999, 10000, 32768, 49152, 27017]
_CRIT = {23, 4444, 5900, 5985, 5986}
_HIGH = {21, 69, 135, 137, 139, 389, 445, 636, 1433, 1521, 2375, 3306, 3389, 5432, 6379, 6443, 9200, 27017, 27018}
_MED = {22, 25, 53, 80, 110, 143, 587, 993, 995, 1080, 3000, 5000, 8080, 8888}


def _risk(port: int) -> str:
    if port in _CRIT:
        return "CRITICAL"
    if port in _HIGH:
        return "HIGH"
    if port in _MED:
        return "MEDIUM"
    return "LOW"


def _banner(host: str, port: int, timeout: float = 0.7) -> str:
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect((host, port))
        if port in (80, 8080, 3000, 5000, 8000, 8081):
            s.send(b"GET / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
        raw = s.recv(256).decode("utf-8", errors="replace")
        s.close()
        for line in raw.splitlines():
            line = line.strip()
            if line:
                return line[:80]
    except Exception:
        pass
    return ""


def _allowed(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_loopback or a.is_private
    except ValueError:
        return False


class ScanReq(BaseModel):
    target: str = Field(max_length=253)
    mode: str = "quick"


async def _name(target: str) -> tuple[str, str | None]:
    """(address, name in VYREX). A machine VYREX knows can be scanned by its name."""
    row = await db.fetch_one("SELECT host_id, ip FROM assets WHERE host_id = %(t)s OR hostname = %(t)s OR ip = %(t)s LIMIT 1", {"t": target})
    if row and row["ip"]:
        return str(row["ip"]).split("/")[0], row["host_id"]
    return target, row["host_id"] if row else None


@router.post("/toolkit/port-scan", summary="Which doors of a machine are open, seen from this server")
async def port_scan(req: ScanReq) -> dict:
    target = req.target.strip()
    address, host = await _name(target)
    return await asyncio.to_thread(_scan, target, address, host, req.mode)


def _scan(target: str, address: str, host: str | None, mode: str) -> dict:
    try:
        ip = socket.gethostbyname(address)
    except OSError:
        return {"error": f"This server does not know a machine called '{target}'. Use its address.", "target": target}
    if not _allowed(ip):
        return {"error": f"{ip} is not a private address. VYREX scans private ranges only, and only machines you may test.", "target": target, "resolved_ip": ip}
    ports = {"quick": _QUICK, "attack": _ATTACK, "top100": _TOP100, "full": list(range(1, 1025))}.get(mode, _QUICK)
    found: list[dict] = []
    answers: Counter = Counter()

    def one(p: int) -> None:
        for wait in (0.8, 2.0):                    # a slow or busy machine gets a second chance
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(wait)
                try:
                    rc = s.connect_ex((ip, p))
                except OSError as e:
                    rc = e.errno or -1
            if rc not in (errno.EAGAIN, errno.ETIMEDOUT, errno.EINPROGRESS) or len(ports) > 200:
                break
        if rc == 0:
            answers["open"] += 1
            try:
                svc = socket.getservbyport(p, "tcp")
            except OSError:
                svc = _SERVICE.get(p, "unknown")
            found.append({"port": p, "service": svc, "risk": _risk(p), "banner": _banner(ip, p)})
        else:
            answers["closed" if rc == errno.ECONNREFUSED else "unreachable" if rc in (errno.ENETUNREACH, errno.EHOSTUNREACH) else "silent"] += 1

    with ThreadPoolExecutor(max_workers=min(100, len(ports))) as ex:
        list(ex.map(one, ports))
    found.sort(key=lambda x: x["port"])
    a = ipaddress.ip_address(ip)
    return {"target": target, "host": host, "resolved_ip": ip, "mode": mode, "scanned": len(ports), "open": found, "answers": dict(answers),
            "note": "This is the VYREX server's own container, not the computer you are sitting at." if a.is_loopback else None,
            "assessment": _assess(target, found, answers)}


def _assess(target: str, found: list[dict], answers: Counter) -> dict:
    if not found:
        if not answers["closed"]:
            why = "no way leads there from this server" if answers["unreachable"] else "nothing answered"
            return {"posture": "UNKNOWN", "notes": [], "summary": f"Nothing can be said about {target}: {why}. The machine may be off, behind a firewall, "
                    "or in a network this server cannot reach (with the air gap on, the server reaches its own network only)."}
        return {"posture": "LOW", "notes": [], "summary": f"{target} answered and none of the tested ports is open."
                + (f" {answers['silent']} ports did not answer, so a firewall drops them." if answers["silent"] else "")}
    crit, high = ([p for p in found if p["risk"] == r] for r in ("CRITICAL", "HIGH"))
    notes = [f"{p['port']} ({p['service']}): remote control or an unencrypted protocol. Close it, or allow it from the administration network only." for p in crit]
    notes += [f"{p['port']} ({p['service']}): data or file service. Only the machines that need it should reach it." for p in high]
    n = len(found)
    return {"posture": "CRITICAL" if crit else "HIGH" if high else "MODERATE" if n > 3 else "LOW", "notes": notes[:8],
            "summary": f"{n} open port{'s' if n > 1 else ''} on {target}" + (f", {len(crit) + len(high)} of them should not be reachable by everybody." if crit or high else ".")}


# ───────────────────────────── e-mail and logs ───────────────────────────────
class MailReq(BaseModel):
    raw: str = Field(min_length=1, max_length=mailcheck.MAX)


class LogReq(BaseModel):
    text: str = Field(min_length=1, max_length=10_000_000)


@router.post("/toolkit/email", summary="Signs of phishing in a raw e-mail, and whether a machine here met its addresses")
async def check_email(req: MailReq) -> dict:
    r = await asyncio.to_thread(mailcheck.read, req.raw, settings.own_domains)
    k = await known.about(r["iocs"])
    bad = [(i, x) for i in k["iocs"] for x in i["listed"]]
    for i, x in bad:
        r["signs"].insert(0, {"weight": "strong", "title": f"Known as bad: {i['value']}", "proof": f"{x['by']}" + (f": {x['info']}" if x["info"] else "")})
    r.update(mailcheck.verdict(r["signs"], len(bad)))
    return {**r, **k}


@router.post("/toolkit/log", summary="What pasted log lines show, per source, and whether the sources are known")
async def check_log(req: LogReq) -> dict:
    r = await asyncio.to_thread(logcheck.read, req.text)
    return {**r, **await known.about(r["iocs"])}
