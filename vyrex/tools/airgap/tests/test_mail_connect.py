"""`make mail`: what it asks, what it keeps, and that a password is never shown. Docker is a pretend one."""
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
PW = "p$a #ss 1"


@pytest.fixture
def site(tmp_path):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "bin").mkdir()
    (tmp_path / "scripts/mail-connect.sh").write_text((ROOT / "scripts/mail-connect.sh").read_text())
    (tmp_path / ".env").write_text("POSTGRES_PASSWORD=keep-me\nSMTP_PORT=25\nSMTP_TLS=none\nSMTP_FROM=vyrex@site.local\n")
    d = tmp_path / "bin/docker"
    d.write_text(f'#!/bin/bash\necho "docker $*" >> "{tmp_path}/asked"\n')
    d.chmod(0o755)

    def run(*args, answers=""):
        r = subprocess.run(["bash", "scripts/mail-connect.sh", *args], cwd=tmp_path, input=answers, capture_output=True, text=True, timeout=30, env={**os.environ, "PATH": f"{tmp_path}/bin:{os.environ['PATH']}"})
        asked = tmp_path / "asked"
        return r, dict(x.split("=", 1) for x in (tmp_path / ".env").read_text().splitlines()), asked.read_text() if asked.exists() else ""
    return tmp_path, run


# server, port, encryption, user, password, from | address, server, port, encryption, user, password, domains, contact
ANSWERS = f"no spaces here\nmail.site.example\n587\nstarttls\nvyrex\n{PW}\nvyrex@site.example\nreport@site.example\n\n\n\n\n{PW}2\n\ncall 1234\n"


def test_it_keeps_what_it_was_told_and_shows_no_password(site):
    d, run = site
    r, env, asked = run(answers=ANSWERS)
    assert r.returncode == 0, r.stderr
    assert env == {"POSTGRES_PASSWORD": "keep-me", "SMTP_HOST": "mail.site.example", "SMTP_PORT": "587", "SMTP_TLS": "starttls", "SMTP_USER": "vyrex", "SMTP_PASSWORD": f"'{PW}'", "SMTP_FROM": "vyrex@site.example",
                   "REPORT_ADDRESS": "report@site.example", "REPORT_IMAP_HOST": "mail.site.example", "REPORT_IMAP_PORT": "993", "REPORT_IMAP_TLS": "tls", "REPORT_IMAP_USER": "report@site.example",
                   "REPORT_IMAP_PASSWORD": f"'{PW}2'", "OWN_DOMAINS": "site.example", "REPORT_CONTACT": "'call 1234'"}
    assert PW not in r.stdout + r.stderr + asked and "up -d api" in asked and "python -m app.mailbox" in asked and "mailgate" not in asked
    before = env
    r, env, _ = run(answers="\n" * 15)                                 # again, only Enter: everything stays as it was
    assert r.returncode == 0 and env == before, r.stderr


def test_a_sealed_site_gets_the_one_way(site):
    d, run = site
    (d / ".env").write_text("COMPOSE_FILE=docker-compose.yml:docker-compose.airgap.yml\nSMTP_PORT=25\nSMTP_TLS=none\nSMTP_FROM=vyrex@site.local\n")
    r, env, asked = run(answers=ANSWERS + "8.8.8.8\n10.0.5.25\n")
    assert r.returncode == 0, r.stderr
    assert "an address inside the site" in r.stderr                       # an address on the internet is not taken
    assert env["MAILGATE"].strip("'") == "587=10.0.5.25:587 993=10.0.5.25:993" and env["MAILGATE_NAME_1"] == "mail.site.example" and env["MAILGATE_NAME_2"] == "mailgate-2"
    assert env["COMPOSE_FILE"] == "docker-compose.yml:docker-compose.airgap.yml:docker-compose.airgap.mail.yml" and "up -d mailgate api" in asked
    r, env, _ = run("--off")
    assert env["REPORT_IMAP_PASSWORD"] == "" and env["SMTP_HOST"] == "mail.site.example"
