"""Regression test suite for optional Windows Event Log permission setup.

Verifies:
1. Detecting denied, healthy, and missing channels with explicit event IDs.
2. Showing permission remediation metadata only for allowlisted channels.
3. Cancelling confirmation tokens without modifying Windows configuration.
4. Rejecting arbitrary channel names, commands, and injection arguments.
5. Successful remediation simulation followed by permission recheck.
6. Failed or cancelled UAC elevation handling.
7. Preservation of read-only access boundaries (membership in Event Log Readers).
8. Protection against unauthenticated, non-admin, and remote client requests.
9. Continuous collection on accessible channels when another channel is denied.
"""

from datetime import datetime, timezone
import os
from pathlib import Path
import time
from typing import Generator
import pytest
from starlette.testclient import TestClient

from traceproof.api.app import create_app
from traceproof.api.deps import get_db_path, get_repo
from traceproof.auth.service import AuthService
from traceproof.collector.permissions import (
    check_user_in_event_log_readers,
    execute_uac_remediation,
    get_permission_token_manager,
    get_remediation_info,
    PermissionTokenManager,
    SUPPORTED_REMEDIATIONS,
)
from traceproof.collector.windows import WindowsEventCollector, WINDOWS_CHANNELS
from traceproof.models.event import SecurityEvent
from traceproof.storage.db import init_db
from traceproof.storage.repository import EventRepository


@pytest.fixture
def permissions_env(tmp_path: Path, monkeypatch):
    """Isolated test environment with fresh SQLite DB for collector testing."""
    monkeypatch.setenv("TRACEPROOF_ALLOW_ANONYMOUS_WRITES", "false")
    monkeypatch.setenv("TRACEPROOF_ADMIN_TOKEN", "test-admin-token")
    monkeypatch.setenv("TRACEPROOF_ANALYST_TOKEN", "test-analyst-token")
    monkeypatch.setenv("TRACEPROOF_OPERATING_MODE", "local_monitoring")
    monkeypatch.setenv("TRACEPROOF_ENABLE_LOCAL_COLLECTOR", "true")

    db_path = tmp_path / "test_permissions.db"
    init_db(db_path)
    repo = EventRepository(db_path)

    auth = AuthService(repo)
    auth.bootstrap_admin("AdminSecret123!", username="admin", must_change=False)
    auth.register_user("analyst_user", "analyst@local.traceproof", "AnalystSecret123!", display_name="Analyst User", role="analyst")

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
            "client": client,
            "db_path": db_path,
            "repo": repo,
            "app": app,
        }

    try:
        repo.conn.close()
    except Exception:
        pass


def test_detecting_denied_channel_and_event_ids(permissions_env):
    """Verify channel probe accurately detects permissions, event IDs, and metadata."""
    repo = permissions_env["repo"]
    collector = WindowsEventCollector()
    status = collector.get_status(repo)

    assert status["is_windows"] is True
    assert len(status["channels"]) == 4

    sec_ch = next(c for c in status["channels"] if c["channel_name"] == "Security")
    for eid in ["4624", "4625", "4688", "5156"]:
        assert eid in sec_ch["event_ids"]
    assert sec_ch["remediation_available"] is True
    assert sec_ch["remediation_action_id"] == "grant_event_log_readers"
    assert sec_ch["status"] in ("PERMISSION_DENIED", "HEALTHY")

    ps_ch = next(c for c in status["channels"] if c["channel_name"] == "Windows PowerShell")
    assert ps_ch["event_ids"] == ["400"]
    assert ps_ch["remediation_available"] is False

    # Probing an uninstalled/missing channel
    missing_probe = collector.probe_channel("NonExistent-Channel-999")
    assert missing_probe["accessible"] is False
    assert missing_probe["status"] in ("NOT_INSTALLED", "ERROR")


def test_permission_info_endpoint(permissions_env):
    """Verify GET /collector/permissions/info returns accurate metadata for Security channel and 404 for invalid."""
    client = permissions_env["client"]
    res = client.get("/api/v1/collector/permissions/info?channel=Security")
    assert res.status_code == 200
    data = res.json()
    assert data["channel_name"] == "Security"
    assert data["action_id"] == "grant_event_log_readers"
    assert data["target_group"] == "Event Log Readers"
    assert "4624" in data["reason"] or "Security" in data["reason"]
    assert len(data["audit_prerequisites"]) >= 3
    assert len(data["manual_instructions"]) >= 2
    assert "rollback_command" in data

    # Invalid channel returns 404
    bad_res = client.get("/api/v1/collector/permissions/info?channel=UnknownChannel")
    assert bad_res.status_code == 404


def test_unauthenticated_and_remote_requests_blocked(permissions_env):
    """Ensure remote callers or unauthenticated users cannot request tokens or apply remediation."""
    client = permissions_env["client"]
    app = permissions_env["app"]

    # 1. Unauthenticated request to token endpoint
    res_unauth = client.post("/api/v1/collector/permissions/token", json={"channel_name": "Security"})
    assert res_unauth.status_code in (401, 403)

    # 2. Authenticate as non-admin analyst
    login_analyst = client.post("/api/v1/auth/login", json={
        "username_or_email": "analyst_user",
        "password": "AnalystSecret123!"
    })
    assert login_analyst.status_code == 200

    # Analyst cannot request permission token
    res_analyst = client.post("/api/v1/collector/permissions/token", json={"channel_name": "Security"})
    assert res_analyst.status_code == 403

    # 3. Authenticate as admin
    client.post("/api/v1/auth/logout")
    login_admin = client.post("/api/v1/auth/login", json={
        "username_or_email": "admin",
        "password": "AdminSecret123!"
    })
    assert login_admin.status_code == 200

    # 4. Remote IP (non-loopback) is rejected with 403 Forbidden even with admin credentials
    remote_client = TestClient(app, client=("192.168.1.100", 54321))
    cookies = client.cookies
    remote_res = remote_client.post(
        "/api/v1/collector/permissions/token",
        json={"channel_name": "Security"},
        cookies=cookies,
    )
    assert remote_res.status_code == 403
    assert "loopback" in remote_res.json()["detail"].lower()


def test_reject_arbitrary_channel_names_and_arguments():
    """Verify input validation strictly rejects command injections and unsupported channels."""
    # 1. execute_uac_remediation with invalid channel
    with pytest.raises(ValueError, match="not in the supported remediation allowlist"):
        execute_uac_remediation("Security; dir", "grant_event_log_readers")

    # 2. execute_uac_remediation with mismatched action ID
    with pytest.raises(ValueError, match="invalid for channel"):
        execute_uac_remediation("Security", "arbitrary_elevated_command")

    # 3. execute_uac_remediation with unsafe username injection
    with pytest.raises(ValueError, match="contains invalid characters"):
        execute_uac_remediation("Security", "grant_event_log_readers", target_user="user; whoami")


def test_cancellation_flow_leaves_windows_untouched(permissions_env):
    """Verify requesting a token and cancelling it permanently invalidates the token without action."""
    client = permissions_env["client"]

    # Admin login
    client.post("/api/v1/auth/login", json={
        "username_or_email": "admin",
        "password": "AdminSecret123!"
    })

    # Request token
    token_res = client.post("/api/v1/collector/permissions/token", json={"channel_name": "Security"})
    assert token_res.status_code == 200
    token = token_res.json()["token"]

    # Cancel token
    cancel_res = client.post("/api/v1/collector/permissions/cancel", json={"confirmation_token": token})
    assert cancel_res.status_code == 200
    assert cancel_res.json()["cancelled"] is True

    # Attempting to apply with cancelled token fails
    apply_res = client.post("/api/v1/collector/permissions/apply", json={
        "channel_name": "Security",
        "confirmation_token": token
    })
    assert apply_res.status_code == 400
    assert "invalid or expired" in apply_res.json()["detail"].lower()


def test_failed_or_cancelled_uac_elevation(permissions_env):
    """Verify handling when user clicks 'No' or cancels the Windows UAC elevation prompt."""
    client = permissions_env["client"]
    app = permissions_env["app"]

    client.post("/api/v1/auth/login", json={
        "username_or_email": "admin",
        "password": "AdminSecret123!"
    })

    token_res = client.post("/api/v1/collector/permissions/token", json={"channel_name": "Security"})
    token = token_res.json()["token"]

    # Inject mock runner returning UAC cancellation (code 1223)
    def mock_uac_cancelled(channel, action, user):
        return {
            "success": False,
            "cancelled": True,
            "channel_name": channel,
            "message": "Windows UAC elevation was cancelled or declined. Permissions were not modified.",
            "group_member": False,
        }

    app.state.mock_remediation_runner = mock_uac_cancelled
    try:
        apply_res = client.post("/api/v1/collector/permissions/apply", json={
            "channel_name": "Security",
            "confirmation_token": token
        })
        assert apply_res.status_code == 200
        data = apply_res.json()
        assert data["success"] is False
        assert data["cancelled"] is True
        assert "cancelled or declined" in data["message"].lower()
    finally:
        app.state.mock_remediation_runner = None


def test_successful_remediation_and_audit_trail(permissions_env):
    """Verify successful remediation simulation updates audit log and returns sign-out instructions."""
    client = permissions_env["client"]
    app = permissions_env["app"]
    repo = permissions_env["repo"]

    client.post("/api/v1/auth/login", json={
        "username_or_email": "admin",
        "password": "AdminSecret123!"
    })

    token_res = client.post("/api/v1/collector/permissions/token", json={"channel_name": "Security"})
    token = token_res.json()["token"]

    def mock_uac_success(channel, action, user):
        return {
            "success": True,
            "cancelled": False,
            "channel_name": channel,
            "action_taken": f"User '{user}' added to local 'Event Log Readers' group.",
            "group_member": True,
            "message": f"User '{user}' was successfully added to 'Event Log Readers'. Sign out required.",
            "rollback_command": 'net localgroup "Event Log Readers" %USERNAME% /delete',
        }

    app.state.mock_remediation_runner = mock_uac_success
    try:
        apply_res = client.post("/api/v1/collector/permissions/apply", json={
            "channel_name": "Security",
            "confirmation_token": token
        })
        assert apply_res.status_code == 200
        data = apply_res.json()
        assert data["success"] is True
        assert data["group_member"] is True
        assert "sign out required" in data["message"].lower()

        # Check that audit entry was written to security_audit_log
        c = repo.conn.cursor()
        c.execute("SELECT event_type, actor, details_json FROM security_audit_log WHERE event_type = 'collector_permission_remediation'")
        row = c.fetchone()
        assert row is not None
        assert row[0] == "collector_permission_remediation"
        assert row[1] == "admin"
    finally:
        app.state.mock_remediation_runner = None


def test_token_expiration_and_single_use():
    """Verify tokens expire after TTL and cannot be reused."""
    mgr = PermissionTokenManager(token_ttl_seconds=1)
    tok = mgr.generate_token("Security", "grant_event_log_readers", "user_1")

    # Immediate redemption succeeds
    ok, act, err = mgr.validate_and_consume(tok, "Security", "user_1")
    assert ok is True
    assert act == "grant_event_log_readers"

    # Second redemption fails (single-use)
    ok2, _, _ = mgr.validate_and_consume(tok, "Security", "user_1")
    assert ok2 is False

    # Expired token fails
    tok_exp = mgr.generate_token("Security", "grant_event_log_readers", "user_1")
    time.sleep(1.1)
    ok3, _, err3 = mgr.validate_and_consume(tok_exp, "Security", "user_1")
    assert ok3 is False
    assert "expired" in (err3 or "").lower()


def test_collection_continues_when_security_channel_denied(permissions_env, monkeypatch):
    """Verify that when the Security channel is denied, collection on accessible channels continues normally without fabricating events."""
    repo = permissions_env["repo"]
    collector = WindowsEventCollector()

    # Ensure Security channel is simulated as denied to test graceful degradation regardless of runner elevation
    orig_probe = collector.probe_channel
    def mock_probe(channel_name):
        if channel_name == "Security":
            return {
                "accessible": False,
                "status": "PERMISSION_DENIED",
                "error": "Access is denied (requires 'Event Log Readers' group or administrator privileges).",
            }
        return orig_probe(channel_name)
    monkeypatch.setattr(collector, "probe_channel", mock_probe)

    cycle_res = collector.poll_cycle(repo)

    # Collection cycle completes without exception
    assert "events_collected" in cycle_res
    assert "timestamp" in cycle_res

    # Channel health shows Security denied and PowerShell healthy
    status = collector.get_status(repo)
    sec = next(c for c in status["channels"] if c["channel_name"] == "Security")
    ps = next(c for c in status["channels"] if c["channel_name"] == "Windows PowerShell")

    assert sec["accessible"] is False
    assert sec["status"] == "PERMISSION_DENIED"
    assert sec["events_collected"] == 0
    assert ps["accessible"] is True

    # Verify no fabricated Security events were created in the repository
    cursor = repo.conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM events WHERE details_json LIKE '%\"channel\": \"Security\"%';")
    sec_event_count = cursor.fetchone()[0]
    assert sec_event_count == 0


def test_public_demo_mode_blocks_permission_setup(permissions_env, monkeypatch):
    """Verify that in Public Demo Mode, administrative Windows permission setup is strictly blocked."""
    client = permissions_env["client"]
    monkeypatch.setenv("TRACEPROOF_OPERATING_MODE", "public_demo")

    # 1. Status indicates Public Demo Mode and remediation disabled
    status_res = client.get("/api/v1/collector/status")
    assert status_res.status_code == 200
    status_data = status_res.json()
    assert status_data["operating_mode"] == "public_demo"
    assert status_data["can_configure_permissions"] is False
    assert "public demo mode" in (status_data["remediation_disabled_reason"] or "").lower()

    # 2. Token generation rejected even with valid admin credentials
    token_res = client.post("/api/v1/collector/permissions/token", json={
        "channel_name": "Security",
        "admin_username": "admin",
        "admin_password": "AdminSecret123!"
    })
    assert token_res.status_code == 403
    assert "public demo mode" in token_res.json()["detail"].lower()

    # 3. Apply remediation rejected in demo mode
    apply_res = client.post("/api/v1/collector/permissions/apply", json={
        "channel_name": "Security",
        "confirmation_token": "some_token_12345678"
    })
    assert apply_res.status_code == 403


def test_in_app_administrator_credential_authentication(permissions_env):
    """Verify in-app TraceProof administrator credential challenge generates a valid token."""
    client = permissions_env["client"]
    repo = permissions_env["repo"]

    # In-app challenge with valid admin credentials
    token_res = client.post("/api/v1/collector/permissions/token", json={
        "channel_name": "Security",
        "admin_username": "admin",
        "admin_password": "AdminSecret123!"
    })
    assert token_res.status_code == 200
    data = token_res.json()
    assert "token" in data
    assert data["authorized_admin"] == "admin"
    assert data["expires_in_seconds"] == 60

    # Verify audit trail recorded administrator authorization without secrets
    cursor = repo.conn.cursor()
    cursor.execute(
        "SELECT event_type, actor, details_json FROM security_audit_log WHERE event_type = 'collector_permission_admin_authorized' ORDER BY audit_id DESC LIMIT 1;"
    )
    row = cursor.fetchone()
    assert row is not None
    assert row["actor"] == "admin"
    details = row["details_json"]
    assert "AdminSecret123!" not in str(details)
    assert "password" not in str(details).lower()


def test_in_app_administrator_credential_rejections(permissions_env):
    """Verify rejection of wrong password, non-admin role, and pending password change."""
    client = permissions_env["client"]
    repo = permissions_env["repo"]
    auth = AuthService(repo)

    # 1. Wrong password returns 401
    bad_res = client.post("/api/v1/collector/permissions/token", json={
        "channel_name": "Security",
        "admin_username": "admin",
        "admin_password": "WrongPassword999!"
    })
    assert bad_res.status_code == 401
    assert "invalid administrator username or password" in bad_res.json()["detail"].lower()

    # 2. Non-admin user (analyst) returns 403
    analyst_res = client.post("/api/v1/collector/permissions/token", json={
        "channel_name": "Security",
        "admin_username": "analyst_user",
        "admin_password": "AnalystSecret123!"
    })
    assert analyst_res.status_code == 403
    assert "administrator role required" in analyst_res.json()["detail"].lower()

    # 3. Administrator with must_change=True returns 403
    cursor = repo.conn.cursor()
    cursor.execute("UPDATE bootstrap_credentials SET must_change = 1 WHERE username = 'admin';")
    repo.conn.commit()

    forced_res = client.post("/api/v1/collector/permissions/token", json={
        "channel_name": "Security",
        "admin_username": "admin",
        "admin_password": "AdminSecret123!"
    })
    assert forced_res.status_code == 403
    assert "change temporary bootstrap password" in forced_res.json()["detail"].lower()


def test_admin_not_initialized_diagnostics(tmp_path: Path, monkeypatch):
    """Verify system diagnostics and CLI instructions when no admin account is initialized."""
    monkeypatch.setenv("TRACEPROOF_OPERATING_MODE", "local_monitoring")
    monkeypatch.setenv("TRACEPROOF_ENABLE_LOCAL_COLLECTOR", "true")
    monkeypatch.setenv("TRACEPROOF_ALLOW_ANONYMOUS_WRITES", "false")

    db_path = tmp_path / "test_uninit_admin.db"
    init_db(db_path)
    repo = EventRepository(db_path)
    # Ensure no admin user exists in DB
    cursor = repo.conn.cursor()
    cursor.execute("DELETE FROM users WHERE role = 'admin';")
    repo.conn.commit()

    app = create_app(db_path=db_path)
    with TestClient(app) as client:
        # 1. Info endpoint reports admin_initialized: False with CLI instructions
        info_res = client.get("/api/v1/collector/permissions/info?channel=Security")
        assert info_res.status_code == 200
        info_data = info_res.json()
        assert info_data["admin_initialized"] is False
        assert "python -m traceproof.cli admin init" in info_data["admin_setup_instructions"]

        # 2. Token endpoint rejects with CLI setup instructions
        token_res = client.post("/api/v1/collector/permissions/token", json={
            "channel_name": "Security",
            "admin_username": "admin",
            "admin_password": "AnyPassword123!"
        })
        assert token_res.status_code == 403
        assert "python -m traceproof.cli admin init" in token_res.json()["detail"]
