"""`make slack`: what it asks, what it keeps, and that a token is never shown. Docker is a pretend one."""
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
BOT, APP = "xoxb-111-222-abcDEF", "xapp-1-A0-333-fedcba"


@pytest.fixture
def site(tmp_path):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "bin").mkdir()
    (tmp_path / "scripts/slack-connect.sh").write_text((ROOT / "scripts/slack-connect.sh").read_text())
    (tmp_path / ".env").write_text("POSTGRES_PASSWORD=keep-me\nSLACK_BOT_TOKEN=old\nCONSOLE_URL=http://old:3001\n")
    d = tmp_path / "bin/docker"
    d.write_text(f'#!/bin/bash\necho "docker $*" >> "{tmp_path}/asked"\n')
    d.chmod(0o755)

    def run(*args, answers=""):
        r = subprocess.run(["bash", "scripts/slack-connect.sh", *args], cwd=tmp_path, input=answers, capture_output=True, text=True, timeout=30, env={**os.environ, "PATH": f"{tmp_path}/bin:{os.environ['PATH']}"})
        return r, (tmp_path / ".env").read_text(), (tmp_path / "asked").read_text() if (tmp_path / "asked").exists() else ""
    return tmp_path, run


def test_it_keeps_what_it_was_told_and_shows_no_token(site):
    d, run = site
    r, env, asked = run(answers=f"wrong\n{BOT}\n{APP}\nC0123456789\n\nhttp://10.0.0.5:3001\n")
    assert r.returncode == 0, r.stderr
    assert sorted(env.splitlines()) == sorted(["POSTGRES_PASSWORD=keep-me", f"SLACK_BOT_TOKEN={BOT}", f"SLACK_APP_TOKEN={APP}", "SLACK_CHANNEL=C0123456789", "SLACK_DETAILS=full", "CONSOLE_URL=http://10.0.0.5:3001"])
    assert "starts with xoxb-" in r.stderr
    assert not [t for t in (BOT, APP) if t in r.stdout + r.stderr + asked]
    assert "up -d api" in asked and "python -m app.slack" in asked and "slackgate" not in asked


def test_a_sealed_site_opens_the_gate_and_closes_it_again(site):
    d, run = site
    sealed = "COMPOSE_FILE=docker-compose.yml:docker-compose.airgap.yml\n"
    (d / ".env").write_text(sealed)
    r, env, asked = run(answers=f"{BOT}\n\n#soc-alerts\nno\n\n")
    assert r.returncode == 0, r.stderr
    assert "COMPOSE_FILE=docker-compose.yml:docker-compose.airgap.yml:docker-compose.airgap.slack.yml\n" in env and "SLACK_DETAILS=short" in env and "SLACK_APP_TOKEN=\n" in env
    assert "up -d slackgate api" in asked
    _, env, _ = run(answers=f"{BOT}\n\n\n\n\n")                           # again: the channel is remembered, the gate is there once
    assert env.count("docker-compose.airgap.slack.yml") == 1 and "SLACK_CHANNEL=#soc-alerts" in env
    r, env, asked = run("--off")
    assert sealed in env and "SLACK_BOT_TOKEN=\n" in env and "rm -sf slackgate" in asked


@pytest.mark.parametrize("answers", [f"{BOT}\n\nnot a channel\n", f"{BOT}\n\nC0123456789\nperhaps\n", ""])
def test_a_wrong_answer_changes_nothing(site, answers):
    d, run = site
    before = (d / ".env").read_text()
    r, env, asked = run(answers=answers)
    assert r.returncode != 0 and env == before and not asked
