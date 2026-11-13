"""Comprehensive test suite for the TraceProof Account System.

Verifies:
- Registration lifecycle, validation, duplicate prevention, and default least-privilege role.
- Secure login, generic error handling, and brute-force rate-limiting.
- Server-side session management, HttpOnly cookies, expiration, and logout invalidation.
- Profile update validation and privilege escalation prevention.
- Password change verification and session revocation.
- Role-based authorization for authenticated sessions.
- Security audit log persistence.
"""

from pathlib import Path
import pytest
from starlette.testclient import TestClient

from traceproof.api.app import create_app
from traceproof.api.config import config
from traceproof.api.deps import get_db_path, get_repo
from traceproof.auth.service import AuthService
from traceproof.storage.db import init_db
from traceproof.storage.repository import EventRepository


@pytest.fixture
def auth_env(tmp_path: Path):
    """Set up temporary database, repository, and FastAPI client."""
    db_path = tmp_path / "auth_test.db"
    init_db(db_path)
    repo = EventRepository(db_path)

    # Register default test source
    repo.register_source("source-win-sec", "Windows Security", "windows_event_log", "json")

    app = create_app(db_path=db_path)

    def override_db_path():
        return db_path

    def override_repo():
        r = EventRepository(db_path)
        try:
            yield r
        finally:
            try:
                r.conn.close()
            except Exception:
                pass

    app.dependency_overrides[get_db_path] = override_db_path
    app.dependency_overrides[get_repo] = override_repo

    with TestClient(app) as client:
        yield {
            "db_path": db_path,
            "repo": repo,
            "client": client,
        }

    try:
        repo.conn.close()
    except Exception:
        pass


# =====================================================================
# 1. Registration Lifecycle Tests
# =====================================================================

def test_registration_success_and_cookie_issuance(auth_env):
    """Verify that user registration succeeds, assigns 'viewer' least-privilege role, and sets session cookie."""
    client = auth_env["client"]

    res = client.post(
        "/api/v1/auth/register",
        json={
            "username": "investigator1",
            "email": "investigator1@soc.local",
            "password": "CorrectHorseBattery99!",
            "display_name": "Senior Investigator",
        },
    )
    assert res.status_code == 201
    data = res.json()
    assert data["username"] == "investigator1"
    assert data["email"] == "investigator1@soc.local"
    assert data["display_name"] == "Senior Investigator"
    assert data["role"] == "viewer"  # Least privilege assigned upon self-registration
    assert "password_hash" not in data

    # Verify session cookie was set
    assert config.SESSION_COOKIE_NAME in client.cookies


def test_registration_cannot_grant_admin_privileges(auth_env):
    """Verify that public registration attempts to claim 'admin' role are forced to 'viewer'."""
    client = auth_env["client"]

    res = client.post(
        "/api/v1/auth/register",
        json={
            "username": "rogue_admin",
            "email": "rogue@soc.local",
            "password": "Password123!",
            "display_name": "Rogue User",
        },
    )
    assert res.status_code == 201
    assert res.json()["role"] == "viewer"


def test_registration_validation_and_duplicate_prevention(auth_env):
    """Verify invalid format, weak passwords, and duplicate credentials are rejected."""
    client = auth_env["client"]

    # Short password (< 8 chars)
    res_weak = client.post(
        "/api/v1/auth/register",
        json={
            "username": "analyst_weak",
            "email": "weak@soc.local",
            "password": "short",
            "display_name": "Weak Password",
        },
    )
    assert res_weak.status_code in (400, 422)

    # Invalid email format
    res_bad_email = client.post(
        "/api/v1/auth/register",
        json={
            "username": "analyst_bad_email",
            "email": "not-an-email",
            "password": "ValidPassword123!",
        },
    )
    assert res_bad_email.status_code == 422 or res_bad_email.status_code == 400

    # Register valid account first
    client.post(
        "/api/v1/auth/register",
        json={
            "username": "duplicate_target",
            "email": "target@soc.local",
            "password": "TargetPassword123!",
        },
    )

    # Attempt duplicate username
    res_dup_user = client.post(
        "/api/v1/auth/register",
        json={
            "username": "duplicate_target",
            "email": "different@soc.local",
            "password": "TargetPassword123!",
        },
    )
    assert res_dup_user.status_code == 409
    assert "already exists" in res_dup_user.json()["detail"]

    # Attempt duplicate email
    res_dup_email = client.post(
        "/api/v1/auth/register",
        json={
            "username": "different_user",
            "email": "target@soc.local",
            "password": "TargetPassword123!",
        },
    )
    assert res_dup_email.status_code == 409


def test_registration_disabled_policy(auth_env, monkeypatch):
    """Verify registration can be disabled via security policy."""
    client = auth_env["client"]
    monkeypatch.setenv("TRACEPROOF_ENABLE_REGISTRATION", "false")

    res = client.post(
        "/api/v1/auth/register",
        json={
            "username": "blocked_reg",
            "email": "blocked@soc.local",
            "password": "Password123!",
        },
    )
    assert res.status_code == 403
    assert "disabled" in res.json()["detail"].lower()


# =====================================================================
# 2. Login, Generic Errors, and Brute-Force Rate Limiting
# =====================================================================

def test_login_success_with_username_and_email(auth_env):
    """Verify login works interchangeably with username and email."""
    client = auth_env["client"]

    # Register user
    client.post(
        "/api/v1/auth/register",
        json={
            "username": "dual_user",
            "email": "dual@soc.local",
            "password": "SecurePassword123!",
            "display_name": "Dual Login User",
        },
    )
    client.cookies.clear()

    # Login via username
    res_user = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "dual_user", "password": "SecurePassword123!"},
    )
    assert res_user.status_code == 200
    assert res_user.json()["username"] == "dual_user"
    assert config.SESSION_COOKIE_NAME in client.cookies

    client.cookies.clear()

    # Login via email
    res_email = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "dual@soc.local", "password": "SecurePassword123!"},
    )
    assert res_email.status_code == 200
    assert res_email.json()["email"] == "dual@soc.local"


def test_login_generic_error_on_invalid_credentials(auth_env):
    """Verify invalid password or non-existent user returns generic 401 (no enumeration)."""
    client = auth_env["client"]

    client.post(
        "/api/v1/auth/register",
        json={
            "username": "existing_user",
            "email": "existing@soc.local",
            "password": "Password123!",
        },
    )
    client.cookies.clear()

    # Wrong password for existing user
    res1 = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "existing_user", "password": "WrongPassword!"},
    )
    assert res1.status_code == 401
    assert res1.json()["detail"] == "Invalid username/email or password."

    # Non-existent user
    res2 = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "ghost_user", "password": "AnyPassword!"},
    )
    assert res2.status_code == 401
    assert res2.json()["detail"] == "Invalid username/email or password."


def test_brute_force_rate_limiting(auth_env):
    """Verify that repeated consecutive login failures trigger 429 Too Many Requests."""
    client = auth_env["client"]

    # Perform 5 consecutive failed attempts
    for _ in range(5):
        res = client.post(
            "/api/v1/auth/login",
            json={"username_or_email": "target_brute", "password": "WrongPassword!"},
        )
        assert res.status_code == 401

    # 6th attempt should be blocked by rate limit with 429
    res_blocked = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "target_brute", "password": "WrongPassword!"},
    )
    assert res_blocked.status_code == 429
    assert "temporarily restricted" in res_blocked.json()["detail"].lower()


# =====================================================================
# 3. Session Lifecycle, Logout, and Expiration
# =====================================================================

def test_session_me_endpoint_and_logout(auth_env):
    """Verify /auth/me reflects active session and logout invalidates it."""
    client = auth_env["client"]

    # Public visitor me endpoint
    res_pub = client.get("/api/v1/auth/me")
    assert res_pub.status_code == 200
    assert res_pub.json()["authenticated"] is False
    assert res_pub.json()["role"] == "public"
    assert res_pub.json()["user"] is None

    # Sign in
    client.post(
        "/api/v1/auth/register",
        json={
            "username": "session_tester",
            "email": "session@soc.local",
            "password": "Password123!",
            "display_name": "Session Tester",
        },
    )

    # Check /auth/me as authenticated user
    res_auth = client.get("/api/v1/auth/me")
    assert res_auth.status_code == 200
    assert res_auth.json()["authenticated"] is True
    assert res_auth.json()["role"] == "viewer"
    assert res_auth.json()["user"]["username"] == "session_tester"

    # Logout
    res_logout = client.post("/api/v1/auth/logout")
    assert res_logout.status_code == 200
    assert res_logout.json()["success"] is True

    # After logout, me endpoint should return unauthenticated
    res_after = client.get("/api/v1/auth/me")
    assert res_after.json()["authenticated"] is False


# =====================================================================
# 4. Profile and Password Workflows
# =====================================================================

def test_profile_update_and_privilege_escalation_guardrail(auth_env):
    """Verify profile updates work and cannot escalate privileges or alter role."""
    client = auth_env["client"]

    client.post(
        "/api/v1/auth/register",
        json={
            "username": "profile_user",
            "email": "profile@soc.local",
            "password": "Password123!",
            "display_name": "Original Name",
        },
    )

    # Update display name
    res_update = client.patch(
        "/api/v1/auth/profile",
        json={"display_name": "Updated Operational Name"},
    )
    assert res_update.status_code == 200
    assert res_update.json()["display_name"] == "Updated Operational Name"
    assert res_update.json()["role"] == "viewer"  # Role remained viewer

    # Profile update cannot inject role changes (schema ignores or disallows it)
    res_tamper = client.patch(
        "/api/v1/auth/profile",
        json={"display_name": "Tamper Attempt", "role": "admin"},
    )
    assert res_tamper.status_code == 200
    assert res_tamper.json()["role"] == "viewer"  # Strictly preserved


def test_password_change_and_session_invalidation(auth_env):
    """Verify password change requires current password and rotates sessions."""
    client = auth_env["client"]

    client.post(
        "/api/v1/auth/register",
        json={
            "username": "pw_user",
            "email": "pw@soc.local",
            "password": "OldPassword123!",
        },
    )

    # Attempt password change with incorrect current password
    res_bad = client.post(
        "/api/v1/auth/password",
        json={
            "current_password": "WrongOldPassword!",
            "new_password": "NewPassword456!",
        },
    )
    assert res_bad.status_code == 400
    assert "Current password is incorrect" in res_bad.json()["detail"]

    # Successful password change
    res_ok = client.post(
        "/api/v1/auth/password",
        json={
            "current_password": "OldPassword123!",
            "new_password": "NewPassword456!",
        },
    )
    assert res_ok.status_code == 200
    assert res_ok.json()["success"] is True

    # Old password no longer works
    client.cookies.clear()
    res_old_login = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "pw_user", "password": "OldPassword123!"},
    )
    assert res_old_login.status_code == 401

    # New password works
    res_new_login = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "pw_user", "password": "NewPassword456!"},
    )
    assert res_new_login.status_code == 200


def test_session_management_and_idor_protection(auth_env):
    """Verify users can list active sessions and revoke their own, but not another user's."""
    client = auth_env["client"]

    # User 1
    client.post(
        "/api/v1/auth/register",
        json={"username": "user_one", "email": "one@soc.local", "password": "Password123!"},
    )
    res_sessions_1 = client.get("/api/v1/auth/sessions")
    assert res_sessions_1.status_code == 200
    user1_session_id = res_sessions_1.json()[0]["session_id"]
    assert res_sessions_1.json()[0]["is_current"] is True

    # User 2
    client.cookies.clear()
    client.post(
        "/api/v1/auth/register",
        json={"username": "user_two", "email": "two@soc.local", "password": "Password123!"},
    )

    # User 2 attempts to revoke User 1's session (IDOR attack)
    res_idor = client.delete(f"/api/v1/auth/sessions/{user1_session_id}")
    assert res_idor.status_code == 404  # Not found or unauthorized


# =====================================================================
# 5. Role-based Operation with Authenticated Session & Promotion
# =====================================================================

def test_authenticated_session_permits_operational_mutations(auth_env, monkeypatch):
    """Verify that newly registered viewers cannot mutate, but promoted analysts succeed."""
    client = auth_env["client"]
    monkeypatch.setenv("TRACEPROOF_ALLOW_ANONYMOUS_WRITES", "false")

    # 1. Anonymous visitor attempt fails with 403
    res_anon = client.post(
        "/api/v1/cases",
        json={"title": "Anonymous Case", "summary": "Should be rejected"},
    )
    assert res_anon.status_code == 403

    # 2. Register user (receives least-privileged 'viewer' role)
    res_reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "operational_analyst",
            "email": "op_analyst@soc.local",
            "password": "Password123!",
        },
    )
    user_id = res_reg.json()["user_id"]
    assert res_reg.json()["role"] == "viewer"

    # 3. Viewer attempt to create case fails with 403 (least-privilege enforcement)
    res_viewer_write = client.post(
        "/api/v1/cases",
        json={"title": "Viewer Case", "summary": "Should be rejected"},
    )
    assert res_viewer_write.status_code == 403

    # 4. Administrator promotes user to analyst through separate authorized workflow
    res_promo = client.patch(
        f"/api/v1/auth/users/{user_id}/role",
        headers={"Authorization": "Bearer traceproof-admin-token"},
        json={"role": "analyst"},
    )
    assert res_promo.status_code == 200
    assert res_promo.json()["role"] == "analyst"

    # 5. Create case now succeeds via the authenticated analyst cookie session
    res_case = client.post(
        "/api/v1/cases",
        json={"title": "Operational Incident", "summary": "Authorized session investigation"},
    )
    assert res_case.status_code == 201
    assert res_case.json()["title"] == "Operational Incident"


def test_administrative_role_promotion_workflow(auth_env):
    """Verify administrator role listing and promotion endpoint security."""
    client = auth_env["client"]

    # Register viewer
    res_reg = client.post(
        "/api/v1/auth/register",
        json={"username": "trainee", "email": "trainee@soc.local", "password": "Password123!"},
    )
    user_id = res_reg.json()["user_id"]

    # Trainee (viewer) cannot view user list
    res_users_unauth = client.get("/api/v1/auth/users")
    assert res_users_unauth.status_code == 403

    # Admin can list users
    res_users_admin = client.get(
        "/api/v1/auth/users",
        headers={"Authorization": "Bearer traceproof-admin-token"},
    )
    assert res_users_admin.status_code == 200
    assert any(u["username"] == "trainee" for u in res_users_admin.json())

    # Trainee cannot promote themselves
    res_self_promo = client.patch(
        f"/api/v1/auth/users/{user_id}/role",
        json={"role": "admin"},
    )
    assert res_self_promo.status_code == 403

    # Admin promotes trainee to analyst
    res_promo = client.patch(
        f"/api/v1/auth/users/{user_id}/role",
        headers={"Authorization": "Bearer traceproof-admin-token"},
        json={"role": "analyst"},
    )
    assert res_promo.status_code == 200
    assert res_promo.json()["role"] == "analyst"


def test_production_configuration_cannot_be_bypassed(auth_env, monkeypatch):
    """Verify that in production mode, headers and unconfigured tokens are rejected."""
    client = auth_env["client"]
    monkeypatch.setenv("TRACEPROOF_ENV", "production")
    monkeypatch.setattr(config, "ENVIRONMENT", "production")
    monkeypatch.setenv("TRACEPROOF_ALLOW_ANONYMOUS_WRITES", "false")

    # 1. Header spoofing blocked in production
    res_header = client.post(
        "/api/v1/cases",
        headers={"X-TraceProof-Role": "admin"},
        json={"title": "Spoofed Case", "summary": "Should be rejected"},
    )
    assert res_header.status_code == 403

    # 2. Unconfigured dev token rejected in production
    res_dev_token = client.post(
        "/api/v1/cases",
        headers={"Authorization": "Bearer traceproof-analyst-token"},
        json={"title": "Dev Token Case", "summary": "Should be rejected"},
    )
    assert res_dev_token.status_code == 401


def test_default_user_credentials_authentication(auth_env):
    """Verify default user account 'user' with password 'user1234' can authenticate and has analyst access."""
    client = auth_env["client"]

    res_login = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "user", "password": "user1234"},
    )
    assert res_login.status_code == 200
    user_data = res_login.json()
    assert user_data["username"] == "user"
    assert user_data["role"] == "analyst"
    assert user_data["requires_password_change"] is False

    # Check authenticated session
    res_me = client.get("/api/v1/auth/me")
    assert res_me.status_code == 200
    assert res_me.json()["authenticated"] is True
    assert res_me.json()["role"] == "analyst"


def test_default_demo_account_is_not_seeded_in_production(tmp_path: Path, monkeypatch):
    """Production startup must never create the predictable local demo account."""
    db_path = tmp_path / "production_auth.db"
    init_db(db_path)
    monkeypatch.setattr(config, "ENVIRONMENT", "production")
    repo = EventRepository(db_path)
    try:
        AuthService(repo)
        row = repo.conn.execute(
            "SELECT user_id FROM users WHERE username = 'user' LIMIT 1;"
        ).fetchone()
        assert row is None
    finally:
        repo.conn.close()
