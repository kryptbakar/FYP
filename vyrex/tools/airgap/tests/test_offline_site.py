"""An installation made from the bundle alone: every file it needs, its own secrets, always sealed."""
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
MADE_THERE = ("certs/", "/proc", "/var/run", "/sys", "/etc", "/")      # made by gen-certs.sh, or the machine's own


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    d = tmp_path_factory.mktemp("site")
    subprocess.run(["bash", str(ROOT / "tools/airgap/run-files.sh"), str(d)], check=True)
    return d


def _run(site, *cmd, **env):
    return subprocess.run(["bash", *cmd], cwd=site, capture_output=True, text=True, env={**os.environ, **env})


def test_everything_the_programs_mount_travels_with_them(site):
    files = [f for f in ROOT.glob("docker-compose*.yml") if (site / f.name).exists()]
    assert len(files) == 10     # core, tools, automation, metrics, each with its seal, the way to Slack and to the mail server
    missing = {}
    for f in files:
        for src in re.findall(r"^\s+- \"?(\.{0,2}/[^:\s\"]*):", f.read_text(), re.M):
            if not src.startswith("./"):
                assert src.startswith(MADE_THERE), (f.name, src)
            elif not src[2:].startswith(MADE_THERE) and not (site / src).exists():
                missing.setdefault(src, []).append(f.name)
    assert not missing


def test_no_secret_and_no_build_leftover_travels(site):
    names = [p.relative_to(site).as_posix() for p in site.rglob("*")]
    assert not [n for n in names if n.endswith((".key", ".pem", ".pyc")) or n == ".env" or "__pycache__" in n]


def test_a_new_site_gets_its_own_secrets_and_keeps_them(site, tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    for d in (a, b):
        d.mkdir()
        shutil.copy(site / ".env.example", d)
        subprocess.run([sys.executable, str(site / "scripts/lab/make_env.py"), str(d)], check=True, capture_output=True)
    read = lambda d: dict(l.split("=", 1) for l in (d / ".env").read_text().splitlines() if re.match(r"[A-Z_]+=", l))
    ea, eb = read(a), read(b)
    assert not [k for k, v in ea.items() if "change_me" in v]
    secret = [k for k, v in ea.items() if re.search(r"[0-9a-f]{40}", v)]
    assert {"POSTGRES_PASSWORD", "TIMESCALE_PASSWORD", "AUDIT_HMAC_KEY", "INGEST_AGENT_TOKEN", "AUTOMATION_TOKEN", "MFA_KEY"} <= set(secret)
    assert len({ea[k] for k in secret}) == len(secret) and not {ea[k] for k in secret} & {eb[k] for k in secret}
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", ea["OPENCTI_ADMIN_TOKEN"])
    assert stat.S_IMODE((a / ".env").stat().st_mode) == 0o600
    assert ea["BIND_ADDR"] == "127.0.0.1"      # no sign-in yet: this machine only


@pytest.fixture
def pretend(site, tmp_path):
    """The site with a docker and a curl that only write down what they were asked."""
    d = tmp_path / "s"
    shutil.copytree(site, d)
    b = tmp_path / "bin"
    b.mkdir()
    for name in ("docker", "curl"):
        (b / name).write_text(f'#!/bin/bash\necho "{name} $*" >> "{tmp_path}/asked"\n')
        (b / name).chmod(0o755)
    (d / "tools/airgap/verify-egress.sh").write_text(f'echo verified >> "{tmp_path}/asked"\n')
    return d, {"PATH": f"{b}:{os.environ['PATH']}"}, tmp_path / "asked"


def _compose(asked):
    return [l for l in asked.read_text().splitlines() if l.startswith("docker compose")]


def test_it_starts_sealed_downloads_nothing_and_proves_the_seal(pretend):
    d, env, asked = pretend
    r = _run(d, "tools/airgap/start-sealed.sh", **env)
    assert r.returncode == 0, r.stderr
    calls = _compose(asked)
    assert calls and all("docker-compose.airgap.yml" in c and "docker-compose.airgap.n8n.yml" in c for c in calls)
    up = [c for c in calls if " up " in c]
    assert not [c for c in calls if "--build" in c]
    assert "--no-build --pull never" in up[0] and "--profile agentic" in up[0]
    assert asked.read_text().rstrip().endswith("verified")
    env_file = (d / ".env").read_text()
    assert "COMPOSE_FILE=docker-compose.yml:docker-compose.n8n.yml:docker-compose.airgap.yml:docker-compose.airgap.n8n.yml\n" in env_file
    assert env_file.count("COMPOSE_PROJECT_NAME=") == 1  # a second installation must never reach the first one's containers
    assert any("feed-sync --seed" in c for c in calls)
    # Twice is the same as once: one line each, and the secrets stay.
    _run(d, "tools/airgap/start-sealed.sh", **env)
    assert sorted((d / ".env").read_text().splitlines()) == sorted(env_file.splitlines())


def test_lists_that_are_loaded_are_not_replaced_by_the_samples(pretend):
    d, env, asked = pretend
    docker = Path(env["PATH"].split(":")[0]) / "docker"
    docker.write_text(docker.read_text() + 'case "$*" in *feed_sync_log*) echo 7 ;; esac\n')
    r = _run(d, "tools/airgap/start-sealed.sh", FEED_SIGNING_PUBKEY="RWQabc", **env)
    assert "stay as they are" in r.stdout and not [c for c in _compose(asked) if "feed-sync" in c]
    assert "\nFEED_SIGNING_PUBKEY=RWQabc\n" in (d / ".env").read_text()


def test_later_commands_keep_the_seal(pretend):
    d, env, asked = pretend
    _run(d, "tools/airgap/start-sealed.sh", **env)
    out = subprocess.run(["make", "-n", "wazuh-pull"], cwd=d, capture_output=True, text=True).stdout
    assert "docker-compose.airgap.tools.yml" in out and " build " not in out      # no source to build from here
    asked.write_text("")
    _run(d, "scripts/agent-run.sh", **env)
    assert not [c for c in _compose(asked) if "--build" in c or " build " in c]
    asked.write_text("")
    _run(d, "scripts/n8n-up.sh", **env)
    assert all("docker-compose.airgap.n8n.yml" in c for c in _compose(asked)) and _compose(asked)


def test_open_is_possible_but_only_when_asked_and_it_says_so(pretend):
    d, env, asked = pretend
    r = _run(d, "tools/airgap/start-sealed.sh", VYREX_OPEN="1", **env)
    assert "NOT sealed" in r.stdout and "verified" not in asked.read_text()
    assert not [c for c in _compose(asked) if "airgap" in c]
