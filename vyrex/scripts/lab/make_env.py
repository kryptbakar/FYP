"""`lab.sh env`, `make env` and the offline installer: .env for a new installation, made from .env.example.

Every value that still says change_me becomes a fresh random one, and the console, the API and the
other web ports listen on this machine only (BIND_ADDR). An existing .env is never touched: the
databases keep the passwords they were created with. Prints names, never values.
"""
from __future__ import annotations

import os
import re
import secrets
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def fill(example: str) -> tuple[str, list[str]]:
    made, out = [], []
    for line in example.splitlines():
        m = re.match(r"([A-Z0-9_]+)=(change_me\S*)\s*$", line, re.I)
        if m:
            value = secrets.token_hex(20)      # hex only: some of these are used inside a URL
            if "OPENSEARCH" in m[1]:           # it asks for upper case, lower case, a digit and a sign
                value = f"Vx1_{value}!"
            line = f"{m[1]}={value}"
            made.append(m[1])
        elif line.strip() in ("AUTOMATION_TOKEN=", "MFA_KEY="):      # n8n's identity; the key that seals the second factors
            line = f"{line.strip()}{secrets.token_hex(32)}"
            made.append(line.split("=")[0])
        elif line.startswith("OPENCTI_ADMIN_TOKEN=0000"):
            line = f"OPENCTI_ADMIN_TOKEN={uuid.uuid4()}"
            made.append("OPENCTI_ADMIN_TOKEN")
        elif line.startswith("BIND_ADDR="):
            line = "BIND_ADDR=127.0.0.1"
        out.append(line)
    return "\n".join(out) + "\n", made


def main(root: Path = ROOT) -> int:
    root = Path(root)
    target = root / ".env"
    if target.exists():
        print(".env exists already and stays as it is: the databases keep the passwords they were created with.")
        return 0
    text, made = fill((root / ".env.example").read_text(encoding="utf-8"))
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f".env written with {len(made)} fresh passwords: {', '.join(made)}")
    print("The web ports listen on this machine only (BIND_ADDR=127.0.0.1). Keep a copy of .env somewhere safe.")
    print("Optional: a free NVD_API_KEY saves about 20 minutes of waiting in the first copy of the CVE catalogue.")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:2]))
