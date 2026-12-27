"""A setting that a site can write into .env must reach a program. INGEST_RATE_PER_SEC, two feed
addresses and the log level were documented there for months and handed to nothing."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.skipif(not (ROOT / ".env.example").exists(), reason="not run from the repository")
def test_every_setting_in_env_example_is_used():
    names = re.findall(r"^([A-Z][A-Z0-9_]+)=", (ROOT / ".env.example").read_text(), re.M)
    files = [*ROOT.glob("docker-compose*.yml"), *(ROOT / "scripts").rglob("*.sh"), *(ROOT / "tools").rglob("*.sh"), ROOT / "Makefile"]
    text = "\n".join(f.read_text(encoding="utf-8") for f in files)
    assert len(names) > 60
    unused = [n for n in names if not re.search(rf"\b{n}\b", text)]
    assert not unused, f"documented in .env.example, read by nothing: {unused}"
