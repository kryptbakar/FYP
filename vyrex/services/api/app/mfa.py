"""Second factor for privileged users: TOTP (RFC 6238), usable fully offline (FR-SEC-04).

Why TOTP: VYREX runs inside an air gap. TOTP needs nothing but a shared secret and a clock on
both sides (any authenticator app, or a hardware token), with no network at sign-in. The
implementation is the RFC's HMAC-SHA1 / 30-second / 6-digit profile that every authenticator
app speaks, written on the standard library and checked against the RFC's own test vectors
(tests/test_mfa.py).

Rules:
* **Who.** When MFA is enforced (production, or ``MFA_REQUIRED=true``), an administrator or
  approver must present a valid code at sign-in; with none enrolled, sign-in is refused (401)
  until they enrol. Any user who HAS enrolled must always present a code.
* **Sessions remember it.** ``sessions.mfa`` records whether the session was opened with a
  second factor; an approval from a session without one is refused (403) while enforced.
* **No replay.** A code is accepted once: the last accepted 30-second step is stored and only
  later steps count. One step of clock skew either way is tolerated (NFR-SEC-05 keeps clocks
  within seconds; this is for the phone in the analyst's hand).
* **Secrets at rest.** The shared secret is encrypted with ``MFA_KEY`` (Fernet), which is held
  outside the database, so a database or backup leak does not hand over second factors
  (FR-SEC-06 spirit). Without a key (development only) it is stored marked ``plain:``;
  production with MFA enforced refuses to start without ``MFA_KEY`` (config.insecure_secrets).
* **Identity-provider users** (header identity through oauth2-proxy) get their second factor
  from Keycloak: require OTP for the SOC Admins and SOC Approvers groups there
  (``IDP_ENFORCES_MFA``, default true, records that this is configured).

Recovery (lost phone): an operator with a shell in the API container runs
``python -m app.mfa reset <username>``; it is written to the audit chain.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct
import sys
import time
from urllib.parse import quote

from .config import settings

STEP_S = 30
DIGITS = 6
SKEW_STEPS = 1
ISSUER = "VYREX"


# ------------------------------------------------------------------------- RFC 6238 ---
def hotp(secret: bytes, counter: int, digits: int = DIGITS) -> str:
    """RFC 4226 HOTP over HMAC-SHA1 with dynamic truncation."""
    mac = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def step_at(t: float | None = None) -> int:
    return int((time.time() if t is None else t) // STEP_S)


def verify(secret: bytes, code: str, last_step: int | None, t: float | None = None) -> int | None:
    """The time step the code matches (within ±SKEW_STEPS and AFTER last_step), else None."""
    code = (code or "").strip().replace(" ", "")
    if not (code.isdigit() and len(code) == DIGITS):
        return None
    now = step_at(t)
    for s in range(now - SKEW_STEPS, now + SKEW_STEPS + 1):
        if last_step is not None and s <= last_step:
            continue                                   # already used: no replay
        if hmac.compare_digest(hotp(secret, s), code):
            return s
    return None


def new_secret() -> bytes:
    return os.urandom(20)                              # 160 bits, the RFC's recommendation


def b32(secret: bytes) -> str:
    return base64.b32encode(secret).decode().rstrip("=")


def otpauth_uri(username: str, secret: bytes) -> str:
    label = quote(f"{ISSUER}:{username}")
    return f"otpauth://totp/{label}?secret={b32(secret)}&issuer={ISSUER}&algorithm=SHA1&digits={DIGITS}&period={STEP_S}"


# ------------------------------------------------------------------ secret at rest ---
def _fernet():
    key = settings.mfa_key
    if not key:
        return None
    from cryptography.fernet import Fernet
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(key.encode()).digest()))


def seal(secret: bytes) -> str:
    f = _fernet()
    return ("fernet:" + f.encrypt(secret).decode()) if f else ("plain:" + b32(secret))


def unseal(stored: str) -> bytes:
    if stored.startswith("fernet:"):
        f = _fernet()
        if f is None:
            raise RuntimeError("MFA secret is encrypted but MFA_KEY is not configured")
        return f.decrypt(stored[len("fernet:"):].encode())
    if stored.startswith("plain:"):
        raw = stored[len("plain:"):]
        return base64.b32decode(raw + "=" * (-len(raw) % 8))
    raise ValueError("unknown MFA secret format")


# ------------------------------------------------------------------------- policy ---
def required_for(role: str | None) -> bool:
    return settings.mfa_enforced and role in settings.mfa_roles


def _cli(argv: list[str]) -> int:
    if argv[:1] == ["reset"] and len(argv) == 2:
        import asyncio

        from . import audit, db

        async def go():
            async with db.transaction() as conn:
                row = await db.tx_execute(
                    conn, "UPDATE users SET totp_secret=NULL, totp_pending=NULL, totp_enabled=false, totp_last_step=NULL "
                          "WHERE username=%(u)s RETURNING username", {"u": argv[1]})
                if row is not None:
                    await audit.append_tx(conn, None, "mfa_reset", "operator-cli", {"username": argv[1]})
                return row
        print("reset" if asyncio.run(go()) else "no such user", file=sys.stderr)
        return 0
    print("usage: python -m app.mfa reset <username>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
