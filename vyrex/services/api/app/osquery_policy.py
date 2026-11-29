"""Which osquery SQL an analyst may run across the fleet (review fix D1.4).

The `osquery` hunt artifact used to send ANY SQL an analyst typed to every agent, where
it ran as `osqueryi --json <query>` with no approval and no signature. osquery is not just
an inventory: tables such as `curl` make outbound HTTP requests, `augeas` and `yara` read
or scan file CONTENTS, `shadow` holds password hashes, `carves` exfiltrates files. A
"read-only hunt" that can do those is neither read-only nor a hunt.

Policy, enforced both here (at creation) and on the agent (at execution, agent/
osquery_policy.go — the two lists MUST stay identical):

* one SELECT statement; no comments, no `;`, no quoted identifiers, no subquery in FROM;
* every table named in a FROM or JOIN must be in ALLOWED_TABLES — a closed allow-list of
  read-only inventory tables. Anything not listed is refused, so a new or obscure
  osquery table is denied by default rather than allowed by omission.

The parser is deliberately small and strict: string literals are removed first (so
`LIKE '%from%'` cannot fake a FROM), then tokens are walked. Anything it cannot classify
is refused — failing closed is the point.
"""
from __future__ import annotations

import re

ALLOWED_TABLES = frozenset({
    # processes & network
    "processes", "process_open_sockets", "listening_ports", "interface_addresses",
    "interface_details", "routes", "arp_cache", "etc_hosts", "etc_services", "iptables",
    # identity (no secrets: `shadow` is deliberately absent)
    "users", "groups", "user_groups", "logged_in_users", "last", "authorized_keys",
    # system & software inventory
    "os_version", "system_info", "kernel_info", "kernel_modules", "uptime", "mounts",
    "deb_packages", "rpm_packages", "python_packages", "docker_containers",
    # persistence locations (metadata, not file contents)
    "crontab", "systemd_units", "startup_items", "suid_bin",
    # file metadata and hashes (never contents)
    "file", "hash",
})

MAX_LEN = 2000
_KEYWORDS = frozenset({
    "where", "group", "order", "limit", "having", "union", "join", "inner", "left", "right",
    "cross", "on", "as", "using", "natural", "outer", "full", "intersect", "except",
    "offset", "window", "select", "from", "all", "distinct",
})
_TOKEN = re.compile(r"[a-z_][a-z0-9_]*|[0-9]+(?:\.[0-9]+)?|\S")
_IDENT = re.compile(r"[a-z_][a-z0-9_]*\Z")
_LITERAL = re.compile(r"'(?:[^']|'')*'")


class Refused(ValueError):
    """Raised with a human-readable reason; the hunt is not created."""


def _ident(tok: str | None) -> bool:
    return tok is not None and bool(_IDENT.match(tok)) and tok not in _KEYWORDS


def tables_in(sql: str) -> list[str]:
    """Every table a FROM/JOIN names, or raise Refused if the query is out of policy."""
    s = (sql or "").strip()
    if s.endswith(";"):
        s = s[:-1].rstrip()
    if not s:
        raise Refused("empty query")
    if len(s) > MAX_LEN:
        raise Refused(f"query longer than {MAX_LEN} characters")
    for bad, why in ((";", "multiple statements"), ("--", "comments"), ("/*", "comments"),
                     ('"', "double-quoted identifiers"), ("`", "quoted identifiers"),
                     ("[", "quoted identifiers")):
        if bad in s:
            raise Refused(f"{why} are not allowed")
    stripped = _LITERAL.sub("''", s)
    if "'" in stripped.replace("''", ""):
        raise Refused("unbalanced string literal")
    toks = _TOKEN.findall(stripped.lower())
    if not toks or toks[0] != "select":
        raise Refused("only a single SELECT statement is allowed")

    tables: list[str] = []
    i, n = 0, len(toks)

    def take_table(j: int) -> int:
        """Read `table [AS] [alias]` at j; return the index after it."""
        if j >= n or toks[j] == "(":
            raise Refused("subqueries in FROM/JOIN are not allowed")
        if not _ident(toks[j]):
            raise Refused(f"cannot read a table name at {toks[j]!r}")
        tables.append(toks[j])
        j += 1
        if j < n and toks[j] == "(":
            raise Refused("table-valued functions are not allowed")
        if j < n and toks[j] == "as":
            if not _ident(toks[j + 1] if j + 1 < n else None):
                raise Refused("malformed alias")
            j += 2
        elif j < n and _ident(toks[j]):
            j += 1                                   # bare alias
        return j

    while i < n:
        t = toks[i]
        if t == "from":
            i = take_table(i + 1)
            while i < n and toks[i] == ",":
                i = take_table(i + 1)
            continue
        if t == "join":
            i = take_table(i + 1)
            continue
        i += 1
    if not tables:
        raise Refused("no table found in the query")
    return tables


def check(sql: str) -> None:
    """Raise Refused unless the query is a single SELECT over allow-listed tables only."""
    denied = sorted({t for t in tables_in(sql) if t not in ALLOWED_TABLES})
    if denied:
        raise Refused(f"table(s) not on the read-only allow-list: {', '.join(denied)}")
