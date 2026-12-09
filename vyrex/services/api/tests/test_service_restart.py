"""service_restart (A1): the action that clears a ghost vulnerability takes a unit name only.

The validation runs before any database write, so this needs no Postgres.
"""
from __future__ import annotations

import asyncio

import pytest
from fastapi import HTTPException

from app.routers import response as R


@pytest.mark.parametrize("bad", ["", "-h", "nginx; reboot", "../../bin/sh", "a b", "x" * 80, None])
def test_bad_service_names_are_refused_before_anything_is_stored(bad):
    a = R.ActionIn(agent_id="agent-001", action_type="service_restart", params={"service": bad})
    with pytest.raises(HTTPException) as e:
        asyncio.run(R.request_action(1, a, who="alice"))
    assert e.value.status_code == 400


def test_service_restart_is_a_destructive_two_person_action():
    assert "service_restart" in R.DESTRUCTIVE
    for ok in ("nginx", "ssh", "postgresql@15-main", "systemd-resolved.service"):
        assert R.SERVICE_NAME.match(ok)
