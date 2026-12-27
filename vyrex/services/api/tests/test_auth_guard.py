"""Tests for the auth-guard decision logic (THREAT-MODEL TB2 enforcement).

The pure functions — path classification and the RBAC decision — are tested without
a DB or a running app, so they run in CI on every push.
"""
from app.auth_guard import (
    Principal,
    authorize,
    is_agent_path,
    is_public,
    requires_admin,
    role_from_groups,
)
from app.config import Settings

ADMIN = Principal("root", "admin", "session")
APPROVER = Principal("appr", "approver", "session")
ANALYST = Principal("ana", "analyst", "session")
VIEWER = Principal("vue", "viewer", "header")


# ---------------------------------------------------------------- path classifiers

def test_public_paths():
    for p in ("/", "/health", "/health/ready", "/version", "/metrics",
              "/openapi.json", "/docs", "/docs/oauth2-redirect", "/auth/login"):
        assert is_public(p), p
    assert not is_public("/findings")
    assert not is_public("/defense/policy")


def test_agent_paths():
    assert is_agent_path("/v1/commands/42/result")
    assert not is_agent_path("/findings")


def test_admin_paths():
    for p in ("/defense/policy", "/defense/heal", "/agent/triage", "/users", "/role-requests/3/approve"):
        assert requires_admin(p), p
    assert not requires_admin("/findings")
    assert not requires_admin("/incidents/1/actions")  # requesting is analyst-level
    assert not requires_admin("/actions/7/approve")    # approving is the approver's, not admin's


def test_role_from_groups():
    """Exact group names, not substrings (review fix D1.4).

    This test used to assert "soc analyst team" -> analyst and "readers" -> viewer, i.e.
    it PINNED the substring match that made a group called "not-an-admin" an admin and
    made membership of ANY group a viewer. Defaults are the Keycloak realm roles."""
    assert role_from_groups("vyrex-admin") == "admin"
    assert role_from_groups("soc-admin") == "admin"
    assert role_from_groups("soc-viewer,soc-analyst") == "analyst"   # most-privileged wins
    assert role_from_groups("soc-approver") == "approver"
    assert role_from_groups("soc-analyst,soc-approver") == "approver"
    assert role_from_groups("soc-approver,soc-admin") == "admin"     # an admin never becomes an approver
    assert role_from_groups("/soc-admin") == "admin"                 # Keycloak full path
    assert role_from_groups("ADMIN") == "admin"                      # case-insensitive
    assert role_from_groups("") is None
    # the old substring false positives:
    assert role_from_groups("not-an-admin") is None
    assert role_from_groups("sysadmin-readonly") is None
    assert role_from_groups("soc analyst team") is None
    assert role_from_groups("readers") is None


# ---------------------------------------------------------------- authorize()

def test_unauthenticated_is_401():
    allowed, status, _ = authorize(None, "GET", "/findings")
    assert not allowed and status == 401


def test_viewer_can_read_not_write():
    assert authorize(VIEWER, "GET", "/findings")[0]
    allowed, status, _ = authorize(VIEWER, "POST", "/incidents/1/actions")
    assert not allowed and status == 403


def test_analyst_can_write_but_not_admin_routes():
    assert authorize(ANALYST, "POST", "/incidents/1/actions")[0]
    allowed, status, _ = authorize(ANALYST, "POST", "/actions/9/approve")
    assert not allowed and status == 403
    allowed, status, _ = authorize(ANALYST, "PUT", "/defense/policy")
    assert not allowed and status == 403


def test_admin_manages_but_cannot_approve_containment():
    """FR-SEC-05 (a): separation of approval and administration."""
    for method, path in [("GET", "/findings"), ("POST", "/incidents/1/actions"), ("PUT", "/defense/policy"),
                         ("POST", "/agent/triage"), ("POST", "/users"), ("POST", "/role-requests/4/approve"),
                         ("POST", "/actions/9/reject"), ("GET", "/actions")]:
        assert authorize(ADMIN, method, path)[0], (method, path)
    allowed, status, reason = authorize(ADMIN, "POST", "/actions/9/approve")
    assert not allowed and status == 403 and "administrators may not approve" in reason


def test_approver_approves_but_cannot_manage():
    assert authorize(APPROVER, "POST", "/actions/9/approve")[0]
    assert authorize(APPROVER, "POST", "/actions/9/reject")[0]
    assert authorize(APPROVER, "POST", "/incidents/1/actions")[0]     # analyst rights
    for method, path in [("POST", "/users"), ("POST", "/role-requests/4/approve"), ("PUT", "/defense/policy")]:
        allowed, status, _ = authorize(APPROVER, method, path)
        assert not allowed and status == 403, (method, path)


def test_analyst_can_neither_approve_nor_reject_containment():
    for path in ("/actions/9/approve", "/actions/9/reject"):
        allowed, status, _ = authorize(ANALYST, "POST", path)
        assert not allowed and status == 403
    assert authorize(ANALYST, "GET", "/actions")[0]


# ---------------------------------------------------------------- enforcement flag

def test_production_forces_auth_required():
    assert Settings(soc_env="production", api_auth_required=False).auth_required is True
    assert Settings(soc_env="development", api_auth_required=False).auth_required is False
    assert Settings(soc_env="development", api_auth_required=True).auth_required is True


def test_an_analyst_sees_what_defense_did_but_cannot_change_it_or_read_where_the_decoys_are():
    for path in ("/defense/policy", "/defense/decisions", "/defense/in-force", "/defense/health"):
        assert authorize(ANALYST, "GET", path)[0], path
        assert not authorize(VIEWER, "GET", path)[0], path
    assert authorize(ANALYST, "GET", "/defense/decoys")[1] == 403
    for method, path in [("PUT", "/defense/policy"), ("POST", "/defense/stop"), ("POST", "/defense/drill"),
                         ("POST", "/defense/actions/4/undo"), ("POST", "/defense/policy/requests/1/confirm")]:
        assert authorize(ANALYST, method, path)[1] == 403, path
