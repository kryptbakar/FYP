"""Sneakernet threat sharing (innovation C4): the parts both sides must agree on.

Two air-gapped organisations learn which attacker indicators they have in common by carrying
one file each way (docs/SNEAKERNET-SHARING.md). The private set intersection itself runs in
tools/psi on an operator workstation, because it holds this site's signing key and a one-time
secret, and neither belongs in the API process. This module has no secrets. It holds:

* canonicalisation: the two sites only match if both turn "EVIL[.]Example.com." into the same
  bytes, so tools/psi imports these functions instead of having its own copy;
* the signed exchange record: what the workstation reports back. The API accepts a record only
  with a valid signature by the site's pinned exchange key, so an analyst with write access
  cannot invent "also seen at another organisation";
* the tables and the pure functions behind routers/sharing.py.

Standard library and app.minisign only, so the tool can import it without the API's packages.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from datetime import datetime, timezone

from . import minisign

DDL = """
CREATE TABLE IF NOT EXISTS sharing_records (
    exchange_id     text NOT NULL,           -- 128 random bits chosen by the requesting site
    event           text NOT NULL,           -- requested | answered | opened | confirmed
    partner_key     text NOT NULL,           -- fingerprint of the partner's pinned public key
    partner_label   text NOT NULL,           -- what WE call that partner
    created_at      timestamptz NOT NULL,    -- when the step ran on the workstation
    own_count       integer NOT NULL,        -- our real set size (never leaves this site)
    sent_items      integer NOT NULL,        -- padded sizes: what the media carried
    received_items  integer NOT NULL,
    matched         integer,                 -- NULL when this step reveals no matches to us
    record_sha256   text NOT NULL,
    imported_by     text NOT NULL,
    imported_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (exchange_id, event)
);
CREATE TABLE IF NOT EXISTS sharing_matches (
    exchange_id text NOT NULL,
    event       text NOT NULL,
    type        text NOT NULL,
    indicator   text NOT NULL,               -- canonical form
    PRIMARY KEY (exchange_id, event, type, indicator),
    FOREIGN KEY (exchange_id, event) REFERENCES sharing_records (exchange_id, event)
);
CREATE INDEX IF NOT EXISTS sharing_matches_indicator ON sharing_matches (indicator);
"""

TYPES = ("ip", "domain", "md5", "sha1", "sha256", "sha512")


# ---------------------------------------------------------------- canonicalisation ---
class Rejected(ValueError):
    """This value cannot be shared; str() is the reason shown to the operator."""


_HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
# The empty file is on every machine: a match on it would mean nothing.
_EMPTY = {hashlib.new(a, b"", usedforsecurity=False).hexdigest() for a in ("md5", "sha1", "sha256", "sha512")}
# Internal addresses repeat in every organisation, so a match is noise, and including them would
# tell a partner about our internal network. The documentation ranges (192.0.2.0/24,
# 198.51.100.0/24, 203.0.113.0/24) are allowed on purpose: the demo and lab data use them.
_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")]
_INTERNAL_SUFFIXES = (".local", ".localhost", ".localdomain", ".internal", ".intranet", ".lan",
                      ".corp", ".home", ".private", ".arpa")
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
# IDNA 2003 and 2008 map these four differently, so two versions of a library could disagree.
_IDNA_AMBIGUOUS = set("\u00df\u03c2\u200c\u200d")


def canonical(value: str) -> tuple[str, str]:
    """(type, value) in the one form both sites compute. Raises Rejected with the reason."""
    v = str(value or "").strip().lower()
    v = v.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")   # reports are often "defanged"
    if not v or len(v) > 300:
        raise Rejected("empty or too long")
    if "/" in v:
        raise Rejected("URLs and networks are not supported: share the host or the address")
    if len(v) in _HASH_LEN and re.fullmatch(r"[0-9a-f]+", v):
        if v in _EMPTY:
            raise Rejected("hash of the empty file")
        return _HASH_LEN[len(v)], v
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return "domain", _domain(v)
    if getattr(ip, "scope_id", None):
        raise Rejected("internal or reserved address")
    ip = getattr(ip, "ipv4_mapped", None) or ip          # ::ffff:1.2.3.4 is 1.2.3.4
    if any(ip in net for net in _INTERNAL_NETS if net.version == ip.version):
        raise Rejected("internal or reserved address")
    return "ip", str(ip)


def _domain(v: str) -> str:
    v = v.rstrip(".")
    if not v.isascii():
        if _IDNA_AMBIGUOUS & set(v):
            raise Rejected("ambiguous international domain: write it in its xn-- form")
        try:
            v = v.encode("idna").decode("ascii").lower()
        except UnicodeError as e:
            raise Rejected("not a valid domain") from e
    labels = v.split(".")
    if len(labels) < 2 or len(v) > 253 or not all(_LABEL.match(x) for x in labels) or labels[-1].isdigit():
        raise Rejected("not an IP address, domain or file hash")
    if v.endswith(_INTERNAL_SUFFIXES):
        raise Rejected("internal domain")
    return v


def canonical_set(values) -> tuple[list[tuple[str, str]], dict[str, int]]:
    """Distinct canonical indicators, sorted, and how many values were left out for each reason."""
    out: set[tuple[str, str]] = set()
    rejected: dict[str, int] = {}
    for v in values:
        try:
            out.add(canonical(v))
        except Rejected as e:
            rejected[str(e)] = rejected.get(str(e), 0) + 1
    return sorted(out), rejected


# ------------------------------------------------------------------ exchange record ---
RECORD_KIND = "vyrex-sharing-record"
EVENTS = ("requested", "answered", "opened", "confirmed")
MATCH_EVENTS = ("opened", "confirmed")        # the only steps that tell US which items matched
MAX_ITEMS = 1 << 20


class BadRecord(ValueError):
    pass


def site_pubkey() -> str:
    """The site's own exchange public key (minisign format), pinned outside the database so
    that write access to the database is not enough to accept a forged record."""
    return os.getenv("SHARING_SITE_PUBKEY", "").strip()


def fingerprint(pubkey_text: str) -> str:
    """Names a key in files and records: 128 bits of SHA-256 over the public key itself. The
    8-byte minisign key id is chosen by whoever made the key, so it cannot identify anyone."""
    _, pub = minisign.load_public_key(pubkey_text)
    return hashlib.sha256(b"VYREX-PSI key" + pub.public_bytes_raw()).hexdigest()[:32]


def record_bytes(record: dict) -> bytes:
    return (json.dumps(record, indent=1, sort_keys=True) + "\n").encode()


def _count(rec: dict, name: str) -> int:
    v = rec.get(name)
    if type(v) is not int or not 0 <= v <= MAX_ITEMS:
        raise BadRecord(f"{name} is missing or out of range")
    return v


def verify_record(text: str, signature: str, pubkey_text: str) -> dict:
    """The parsed record, if it is signed by this site's own exchange key and well formed."""
    try:
        minisign.verify(text.encode(), signature, pubkey_text)
        own = fingerprint(pubkey_text)
    except minisign.BadSignature as e:
        raise BadRecord(f"signature: {e}") from e
    try:
        rec = json.loads(text)
    except ValueError as e:
        raise BadRecord("not JSON") from e
    if not isinstance(rec, dict) or rec.get("kind") != RECORD_KIND or rec.get("version") != 1:
        raise BadRecord("not a version 1 VYREX sharing record")
    if rec.get("event") not in EVENTS:
        raise BadRecord("unknown event")
    if rec.get("site_key") != own:
        raise BadRecord("record belongs to another site")
    for k in ("exchange", "partner_key"):
        if not re.fullmatch(r"[0-9a-f]{32}", str(rec.get(k))):
            raise BadRecord(f"{k} is malformed")
    if rec["partner_key"] == own:
        raise BadRecord("a site cannot be its own partner")
    if not isinstance(rec.get("partner_label"), str) or not 1 <= len(rec["partner_label"]) <= 80:
        raise BadRecord("partner_label is malformed")
    try:
        when = datetime.fromisoformat(rec["created_at"])
    except (KeyError, TypeError, ValueError) as e:
        raise BadRecord("created_at is malformed") from e
    if when.tzinfo is None:
        raise BadRecord("created_at has no timezone")
    for k in ("own_count", "sent_items", "received_items"):
        _count(rec, k)
    matches = rec.get("matches")
    if rec["event"] not in MATCH_EVENTS:
        if matches is not None:
            raise BadRecord(f"a '{rec['event']}' step cannot know any matches")
        return rec
    if not isinstance(matches, list) or len(matches) > rec["own_count"]:
        raise BadRecord("matches are missing, or more than our own set")
    seen = set()
    for m in matches:
        try:
            if canonical(m["value"]) != (m["type"], m["value"]):
                raise BadRecord("a match is not in canonical form")
        except (Rejected, KeyError, TypeError) as e:
            raise BadRecord(f"invalid match: {e}") from e
        seen.add((m["type"], m["value"]))
    if len(seen) != len(matches):
        raise BadRecord("duplicate matches")
    return rec


# ------------------------------------------------------------------------- evidence ---
MEANING = {
    "opened": "we asked; the partner's answer contains this indicator",
    "confirmed": "the partner asked, and proved it holds this indicator too",
}
LIMIT = ("A partner had this indicator on its list when the exchange ran. That is the partner's "
         "statement, not our observation: it says nothing about when, where or how reliably they saw "
         "it, and two sites using the same public feed can match without a shared attacker.")
NO_EXCHANGE = "no exchange has been imported yet"


def evidence(indicator: tuple[str, str] | None, rows: list[dict], exchanges: int,
             now: datetime | None = None) -> dict:
    """What the exchanges say about one indicator. `rows`: its matches, one per exchange step.

    also_seen is None (not False) when nothing was exchanged or the finding has no indicator we
    can share: "we never asked" and "we asked and nobody had it" are different answers.
    """
    now = now or datetime.now(timezone.utc)
    base = {"indicator": None if indicator is None else {"type": indicator[0], "value": indicator[1]},
            "organisations": 0, "evidence": [], "limit": LIMIT}
    if indicator is None:
        return {**base, "also_seen": None, "reason": "this finding has no shareable indicator"}
    if not exchanges:
        return {**base, "also_seen": None, "reason": NO_EXCHANGE}
    if not rows:
        return {**base, "also_seen": False,
                "reason": "no partner exchange has matched it; that is not evidence it is harmless"}
    ev = [{"partner": r["partner_label"], "partner_key": r["partner_key"], "exchange": r["exchange_id"],
           "how": r["event"], "meaning": MEANING[r["event"]], "at": r["created_at"],
           "age_days": round((now - r["created_at"]).total_seconds() / 86400, 1)} for r in rows]
    ev.sort(key=lambda e: e["at"], reverse=True)
    return {**base, "also_seen": True, "organisations": len({e["partner_key"] for e in ev}),
            "last_exchange_at": ev[0]["at"], "evidence": ev}
