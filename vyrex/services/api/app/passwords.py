"""Password-hash policy audit (FR-SEC-06 c).

Every hash records its algorithm and parameters (``pbkdf2_sha256$<iterations>$<hex>``,
routers/auth.py), and a hash below policy is upgraded the next time its user signs in. An
account that never signs in again keeps its weak hash, and that hash is exactly what a
database or backup leak would hand an attacker to crack offline. This module finds them:

    python -m app.passwords weak-hashes                 # list; exit 1 if any are below policy
    python -m app.passwords weak-hashes --force-reset   # retire every weak hash (audited)
    python -m app.passwords weak-hashes --user bob ...  # only these accounts
    python -m app.passwords set-password <username>     # new password from stdin (audited)

The listing prints usernames and hash PARAMETERS only, never a hash or salt.

**Forced reset.** There is no "must change password" flag and no admin password reset in
the API, and the user's own route (POST /auth/password) needs the old password, which would
keep the weak hash usable. So ``--force-reset`` overwrites the weak hash with the marker
``reset_required$0$``: the crackable digest is gone from the database, nothing verifies
against the marker, sign-in answers 403 saying an administrator must set a new password,
and the user's sessions end (a retired credential should not keep sessions alive). Nothing
else about the account changes: role, MFA enrolment and history stay. The UPDATE only
applies if the stored hash is still the weak one that was listed, so a user who signed in
(and was upgraded) in between is left alone. Both steps are written to the audit chain.

At API startup ``warn_weak_hashes`` logs the NUMBER of weak hashes at warning level (no
names: logs are shipped widely); the CLI gives the names to whoever runs it.
"""
from __future__ import annotations

import asyncio
import getpass
import logging
import os
import re
import sys

from .routers.auth import (DEMO_PASSWORDS, HASH_ALG, LEGACY_ITERATIONS, MIN_PASSWORD_LEN, PBKDF2_ITERATIONS,
                           RESET_ALG, RESET_MARKER, _hash)

log = logging.getLogger("api.passwords")

POLICY = f"{HASH_ALG} with at least {PBKDF2_ITERATIONS} iterations"
_SAFE_ALG = re.compile(r"[A-Za-z0-9_.-]{1,32}")
_LEGACY_HEX = re.compile(r"[0-9a-f]{64}")


def classify(stored: str | None) -> dict:
    """The parameters of one stored hash and whether it meets policy. Never returns the hash.

    status: ``ok`` | ``weak`` (below policy, or an unknown/legacy format) | ``reset`` (already
    retired, waiting for an administrator to set a new password).
    """
    stored = stored or ""
    if stored.startswith(RESET_ALG + "$"):
        return {"algorithm": RESET_ALG, "iterations": None, "status": "reset",
                "problem": "retired: an administrator must set a new password"}
    if "$" not in stored:
        if _LEGACY_HEX.fullmatch(stored):
            return {"algorithm": HASH_ALG, "iterations": LEGACY_ITERATIONS, "status": "weak",
                    "problem": f"legacy bare-hex hash ({LEGACY_ITERATIONS} iterations, no parameters recorded)"}
        return {"algorithm": "unknown", "iterations": None, "status": "weak", "problem": "unrecognised hash format"}
    parts = stored.split("$", 2)
    alg = parts[0] if _SAFE_ALG.fullmatch(parts[0]) else "unknown"
    try:
        iters = int(parts[1])
    except (IndexError, ValueError):
        return {"algorithm": alg, "iterations": None, "status": "weak", "problem": "unrecognised hash format"}
    if alg != HASH_ALG:
        return {"algorithm": alg, "iterations": iters, "status": "weak",
                "problem": f"algorithm {alg} is not {HASH_ALG}"}
    if iters < PBKDF2_ITERATIONS:
        return {"algorithm": alg, "iterations": iters, "status": "weak",
                "problem": f"{iters} iterations < {PBKDF2_ITERATIONS}"}
    return {"algorithm": alg, "iterations": iters, "status": "ok", "problem": None}


async def _rows(usernames: list[str] | None = None) -> list[dict]:
    from . import db
    if usernames:
        return await db.fetch("SELECT username, password_hash FROM users WHERE username = ANY(%(u)s) "
                              "ORDER BY username", {"u": list(usernames)})
    return await db.fetch("SELECT username, password_hash FROM users ORDER BY username")


async def audit_hashes(usernames: list[str] | None = None) -> list[dict]:
    """Every account (or the named ones) with its hash parameters and status, without the hash."""
    out = []
    for r in await _rows(usernames):
        out.append({"username": r["username"], **classify(r["password_hash"])})
    return out


async def weak_hashes(usernames: list[str] | None = None) -> list[dict]:
    return [a for a in await audit_hashes(usernames) if a["status"] == "weak"]


async def force_reset(usernames: list[str] | None = None, actor: str = "operator-cli") -> list[str]:
    """Retire every weak hash (optionally only the named accounts); returns who was reset."""
    from . import audit, db
    done = []
    for r in await _rows(usernames):
        info = classify(r["password_hash"])
        if info["status"] != "weak":
            continue
        async with db.transaction() as conn:
            # Only if the hash is still the weak one just read: a sign-in in between has
            # already upgraded it, and that user must not be locked out.
            row = await db.tx_execute(
                conn, "UPDATE users SET password_hash=%(m)s, salt='' "
                      "WHERE username=%(u)s AND password_hash=%(old)s RETURNING username",
                {"m": RESET_MARKER, "u": r["username"], "old": r["password_hash"]})
            if row is None:
                continue
            await db.tx_execute(conn, "DELETE FROM sessions WHERE username=%(u)s", {"u": r["username"]})
            await audit.append_tx(conn, None, "password_reset_forced", actor,
                                  {"username": r["username"], "algorithm": info["algorithm"],
                                   "iterations": info["iterations"], "reason": info["problem"]})
        done.append(r["username"])
    return done


async def set_password(username: str, password: str, actor: str = "operator-cli") -> bool:
    """An administrator sets a new password (the way back from a forced reset). Audited."""
    from . import audit, db
    if len(password) < MIN_PASSWORD_LEN or password in DEMO_PASSWORDS:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LEN} characters and not a demo password")
    salt = os.urandom(16).hex()
    async with db.transaction() as conn:
        row = await db.tx_execute(conn, "UPDATE users SET password_hash=%(h)s, salt=%(s)s "
                                        "WHERE username=%(u)s RETURNING username",
                                  {"h": _hash(password, salt), "s": salt, "u": username})
        if row is None:
            return False
        await db.tx_execute(conn, "DELETE FROM sessions WHERE username=%(u)s", {"u": username})
        await audit.append_tx(conn, None, "password_set", actor, {"username": username})
    return True


def warning_message(n_weak: int, n_reset: int = 0) -> str | None:
    if not (n_weak or n_reset):
        return None
    parts = []
    if n_weak:
        parts.append(f"{n_weak} account(s) have a password hash below policy ({POLICY}); they are upgraded "
                     "only at the next sign-in. List them with `python -m app.passwords weak-hashes`, "
                     "retire them with --force-reset")
    if n_reset:
        parts.append(f"{n_reset} account(s) have a retired password and cannot sign in until an "
                     "administrator sets a new one")
    return "FR-SEC-06: " + "; ".join(parts)


async def warn_weak_hashes() -> int:
    """Startup check: log the COUNT of weak hashes (never the names). Returns the count."""
    try:
        accounts = await audit_hashes()
    except Exception as e:  # noqa: BLE001  (startup must not fail on this check)
        log.info("password-hash audit deferred: %s", e)
        return 0
    n_weak = sum(1 for a in accounts if a["status"] == "weak")
    n_reset = sum(1 for a in accounts if a["status"] == "reset")
    msg = warning_message(n_weak, n_reset)
    if msg:
        log.warning(msg)
    else:
        log.info("password hashes: all %d meet policy (%s)", len(accounts), POLICY)
    return n_weak


# ---------------------------------------------------------------------------- CLI ---
_USAGE = ("usage: python -m app.passwords weak-hashes [--force-reset] [--user NAME ...]\n"
          "       python -m app.passwords set-password <username>   (new password on stdin)")


def _print_table(rows: list[dict]) -> None:
    w = max([len("username")] + [len(r["username"]) for r in rows])
    print(f"{'username':<{w}}  {'algorithm':<15}  {'iterations':>10}  problem")
    for r in rows:
        it = "-" if r["iterations"] is None else str(r["iterations"])
        print(f"{r['username']:<{w}}  {r['algorithm']:<15}  {it:>10}  {r['problem']}")


def _read_password() -> str:
    if sys.stdin.isatty():
        pw = getpass.getpass("new password: ")
        if getpass.getpass("again: ") != pw:
            raise ValueError("the passwords differ")
        return pw
    return sys.stdin.readline().rstrip("\r\n")


def _cli(argv: list[str]) -> int:
    if argv[:1] == ["weak-hashes"]:
        rest, force, users = argv[1:], False, []
        while rest:
            a = rest.pop(0)
            if a == "--force-reset":
                force = True
            elif a == "--user" and rest:
                users.append(rest.pop(0))
            else:
                print(_USAGE, file=sys.stderr)
                return 2
        accounts = asyncio.run(audit_hashes(users or None))
        weak = [a for a in accounts if a["status"] == "weak"]
        retired = [a for a in accounts if a["status"] == "reset"]
        if weak:
            _print_table(weak)
        print(f"{len(weak)} of {len(accounts)} account(s) below policy ({POLICY})")
        if retired:
            print(f"{len(retired)} account(s) already retired, waiting for a new password: "
                  + ", ".join(a["username"] for a in retired))
        if not weak:
            return 0
        if not force:
            print("re-run with --force-reset to retire these hashes (the users then need an "
                  "administrator to set a new password)", file=sys.stderr)
            return 1
        done = asyncio.run(force_reset([a["username"] for a in weak]))
        print(f"retired {len(done)} hash(es): {', '.join(done) or '-'}")
        skipped = sorted({a["username"] for a in weak} - set(done))
        if skipped:
            print(f"left alone (upgraded by a sign-in meanwhile): {', '.join(skipped)}")
        print("next: python -m app.passwords set-password <username> for each, then tell the user",
              file=sys.stderr)
        return 0
    if argv[:1] == ["set-password"] and len(argv) == 2:
        try:
            ok = asyncio.run(set_password(argv[1], _read_password()))
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 2
        print("password set; the user's sessions were ended" if ok else "no such user", file=sys.stderr)
        return 0 if ok else 1
    print(_USAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
