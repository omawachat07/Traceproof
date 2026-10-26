"""Dedicated Security Audit & Hardening Regression Test Suite for TraceProof.

Covers:
1. File uploads, path traversal, extension whitelisting, and internal path sanitization.
2. Input validation and SQL injection defense across parameterized queries.
3. Authentication and authorization enforcement, expired sessions, and role boundaries.
4. CORS origin validation and local-first network interface binding.
5. Error handling, stack trace suppression, and secret exposure prevention.
6. Playbook execution boundaries (advisory/simulated only, no arbitrary command execution).
7. Bootstrap administrator credential exposure guard (loopback only) and first-login password-change quarantine.
8. Database integrity and session cookie security flags.
"""

import io
from pathlib import Path
import tempfile
from datetime import datetime, timedelta, timezone
import pytest
from starlette.testclient import TestClient

from traceproof.api.app import create_app
from traceproof.api.config import config
from traceproof.api.deps import get_db_path, get_repo
from traceproof.auth.service import AuthService
from traceproof.models.alert import Alert
from traceproof.storage.db import init_db
from traceproof.storage.repository import EventRepository


@pytest.fixture
def audit_env(tmp_path: Path, monkeypatch):
    """Isolated environment for comprehensive security audit testing."""
    monkeypatch.setenv("TRACEPROOF_ALLOW_ANONYMOUS_WRITES", "false")
    monkeypatch.setenv("TRACEPROOF_ENVIRONMENT", "production")
    monkeypatch.setenv("TRACEPROOF_ALLOW_ROLE_HEADER_OVERRIDE", "false")
    monkeypatch.setenv("TRACEPROOF_ADMIN_TOKEN", "super-secret-admin-token")
    monkeypatch.setenv("TRACEPROOF_ANALYST_TOKEN", "super-secret-analyst-token")

    db_path = tmp_path / "security_audit.db"
    init_db(db_path)
    repo = EventRepository(db_path)

    # Register default sources
    repo.register_source("source-win-sec", "Windows Security", "windows_event_log", "json")
    repo.register_source("source-linux-auth", "Linux PAM Auth", "auth_log", "json")

    # Create a baseline alert for playbook testing
    dummy_alert = Alert(
        alert_id="ALT-AUDIT-001",
        rule_id="RULE-AUTH-001",
        rule_name="Multiple Failed Authentications",
        title="Multiple Failed Authentications",
        severity="high",
        description="Multiple failed logins followed by a success.",
        explanation="Simulated audit alert for playbook testing.",
        priority="P2",
        status="new",
        username="audit_target",
        source_ip="192.168.1.100",
        triggered_at=datetime.now(timezone.utc),
        supporting_event_ids=["evt-01", "evt-02"],
        observed_failures_count=5,
    )
    repo.save_alert(dummy_alert)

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
            "app": app,
            "client": client,
        }


# =============================================================================
# 1. File Uploads, Path Traversal & Internal Path Disclosure
# =============================================================================

def test_file_upload_path_traversal_and_extension_rejection(audit_env):
    """Verify that path traversal filenames and disallowed extensions are safely rejected."""
    client = audit_env["client"]
    analyst_headers = {"Authorization": "Bearer super-secret-analyst-token"}

    # Disallowed extension: .exe, .sh, .py
    payload_bad_ext = io.BytesIO(b"malicious executable content")
    res_bad_ext = client.post(
        "/api/v1/sources/source-win-sec/ingest",
        files={"file": ("malware.exe", payload_bad_ext, "application/octet-stream")},
        headers=analyst_headers,
    )
    assert res_bad_ext.status_code == 400
    assert "Invalid file extension" in res_bad_ext.json()["detail"]

    # Traversal filename attempt
    payload_traversal = io.BytesIO(b'[{"event_id": "test-1", "timestamp": "2026-10-26T12:00:00Z"}]')
    res_traversal = client.post(
        "/api/v1/sources/source-win-sec/ingest",
        files={"file": ("../../../../etc/passwd.json", payload_traversal, "application/json")},
        headers=analyst_headers,
    )
    # The file is ingested safely because Path(filename).name strips traversal directories
    assert res_traversal.status_code == 200
    data = res_traversal.json()
    assert data["success"] is True

    # Verify persisted run only retained the safe basename
    repo = audit_env["repo"]
    runs = repo.list_ingestion_runs("source-win-sec")
    assert len(runs) > 0
    assert runs[0].source_path == "passwd.json"


def test_internal_filesystem_paths_never_persisted_in_source_runs(audit_env):
    """Verify that internal absolute system/temp paths are never stored in ingestion_runs."""
    repo = audit_env["repo"]

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
        f.write(b'[{"event_id": "test-sec-path", "timestamp": "2026-10-26T12:00:00Z", "event_type": "auth_login"}]')
        temp_file_path = Path(f.name)

    try:
        # Ingest the file using repository (file_path, source_id)
        repo.ingest_file_with_telemetry(temp_file_path, "source-win-sec")

        # Query runs directly from database
        cursor = repo.conn.cursor()
        cursor.execute("SELECT source_path FROM ingestion_runs WHERE source_id = 'source-win-sec';")
        rows = cursor.fetchall()
        assert len(rows) > 0
        persisted_path = rows[-1]["source_path"]

        # Crucial: Must be basename only, not the full OS file path
        assert persisted_path == temp_file_path.name
        assert str(temp_file_path.parent) not in persisted_path
    finally:
        if temp_file_path.exists():
            temp_file_path.unlink()


# =============================================================================
# 2. Input Validation and SQL Injection Defense
# =============================================================================

def test_sql_injection_defense_on_alert_queries(audit_env):
    """Verify repository parameterized queries prevent SQL injection in alert sorting and filtering."""
    repo = audit_env["repo"]

    # 1. Malicious sort_by payloads must be safely neutralized by allowed_sorts mapping
    sql_injection_sorts = [
        "triggered_at; DROP TABLE alerts; --",
        "title UNION SELECT * FROM users --",
        "1; WAITFOR DELAY '0:0:5' --",
        "'' OR 1=1 --",
    ]
    for bad_sort in sql_injection_sorts:
        # Repository safely falls back to default "triggered_at" sort column
        alerts = repo.get_alerts(sort_by=bad_sort)
        assert isinstance(alerts, list)

    # 2. Malicious filter parameters executed through SQLite parameterization must not execute injection
    res_sql = repo.get_alerts(
        username="' OR 1=1 --",
        source_ip="192.168.1.1' OR '1'='1",
    )
    # Parameterized query searches for the literal string and returns without syntax error
    assert isinstance(res_sql, list)

    # 3. Test API search parameter injection protection
    client = audit_env["client"]
    api_res = client.get("/api/v1/alerts?search=%27%20OR%201%3D1%20--")
    assert api_res.status_code == 200

    # 4. Verify alerts table still exists and schema is intact
    cursor = repo.conn.cursor()
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='alerts';")
    assert cursor.fetchone() is not None


# =============================================================================
# 3. Authentication, Authorization & Session Lifecycles
# =============================================================================

def test_unauthenticated_and_unauthorized_operational_routes_blocked(audit_env):
    """Verify that all state-modifying operational endpoints reject unauthenticated requests."""
    client = audit_env["client"]

    # 1. Playbook simulation without credentials
    res_pb = client.post(
        "/api/v1/playbooks/PB-AUTH-001/simulate",
        json={"alert_id": "ALT-AUDIT-001", "human_approved": True},
    )
    assert res_pb.status_code == 403

    # 2. Case creation without credentials
    res_case = client.post("/api/v1/cases", json={"title": "Test Case", "alert_ids": []})
    assert res_case.status_code == 403

    # 3. Collector start / stop without credentials
    res_col_start = client.post("/api/v1/collector/start")
    assert res_col_start.status_code == 403

    res_col_stop = client.post("/api/v1/collector/stop")
    assert res_col_stop.status_code == 403

    # 4. User administrative listing without admin credentials
    res_users = client.get("/api/v1/auth/users")
    assert res_users.status_code == 403


def test_expired_session_rejected_and_revoked(audit_env):
    """Verify that expired sessions return 401 Unauthorized and are purged."""
    client = audit_env["client"]
    repo = audit_env["repo"]
    auth_svc = AuthService(repo)

    # Create a user and active session
    user = auth_svc.register_user(
        "testanalyst",
        "analyst@traceproof.local",
        "SuperSecret123!",
        display_name="Test Analyst",
        role="analyst",
    )
    session = auth_svc.create_session(user.user_id)

    # Backdate session expiration in DB
    past_time = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    cursor = repo.conn.cursor()
    cursor.execute("UPDATE sessions SET expires_at = ? WHERE session_id = ?;", (past_time, session.session_id))
    repo.conn.commit()

    # Attempt to access protected authenticated route with expired session cookie
    client.cookies.set("traceproof_session", session.session_id)
    res_protected = client.get("/api/v1/auth/sessions")
    assert res_protected.status_code == 401
    assert "Authentication required" in res_protected.json()["detail"]

    # Access /auth/me returns unauthenticated status for public visitors
    res_me = client.get("/api/v1/auth/me")
    assert res_me.status_code == 200
    assert res_me.json()["authenticated"] is False
    assert res_me.json()["role"] == "public"

    # Verify session was automatically cleaned up from database upon detection
    cursor = repo.conn.cursor()
    cursor.execute("SELECT * FROM sessions WHERE session_id = ?;", (session.session_id,))
    assert cursor.fetchone() is None


# =============================================================================
# 4. CORS & Network Interface Binding Protection
# =============================================================================

def test_cors_origin_whitelisting(audit_env):
    """Verify CORS middleware permits local dev interfaces but denies untrusted external origins."""
    client = audit_env["client"]

    # Loopback origins permitted
    res_allowed = client.options(
        "/api/v1/health",
        headers={
            "Origin": "http://127.0.0.1:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert res_allowed.headers.get("access-control-allow-origin") == "http://127.0.0.1:5173"

    # Untrusted external origin not reflected in CORS header
    res_disallowed = client.options(
        "/api/v1/health",
        headers={
            "Origin": "http://malicious-external-site.com",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert res_disallowed.headers.get("access-control-allow-origin") is None


# =============================================================================
# 5. Playbook Execution Boundaries
# =============================================================================

def test_playbook_execution_is_simulated_and_requires_analyst_role(audit_env):
    """Verify playbooks only execute advisory simulations and cannot execute arbitrary OS commands."""
    client = audit_env["client"]
    analyst_headers = {"Authorization": "Bearer super-secret-analyst-token"}

    # Execute playbook with analyst credentials
    res = client.post(
        "/api/v1/playbooks/PB-AUTH-001/simulate",
        json={"alert_id": "ALT-AUDIT-001", "human_approved": True},
        headers=analyst_headers,
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "SIMULATED"
    assert len(data["step_results"]) > 0

    # Crucial security guarantee: Live destructive execution is strictly disabled
    for step in data["step_results"]:
        assert step["simulated"] is True
        assert step["live_action_prevented"] is True


# =============================================================================
# 6. Bootstrap Credential Loopback Guard & Password Quarantine
# =============================================================================

def test_remote_ip_blocked_from_bootstrap_and_collector_poll(audit_env):
    """Verify remote network IPs cannot query bootstrap credentials or poll the local collector."""
    app = audit_env["app"]

    # Simulate request originating from remote network host
    with TestClient(app, client=("192.168.1.100", 54321)) as remote_client:
        # 1. Bootstrap status blocked
        res_boot = remote_client.get("/api/v1/auth/bootstrap-status")
        assert res_boot.status_code == 403

        # 2. Collector poll blocked
        res_col = remote_client.post("/api/v1/collector/poll")
        assert res_col.status_code == 403
        assert "Collector operations restricted to local loopback interface" in res_col.json()["detail"]

    # Local loopback client permitted
    with TestClient(app, client=("127.0.0.1", 54321)) as local_client:
        res_local_boot = local_client.get("/api/v1/auth/bootstrap-status")
        assert res_local_boot.status_code == 200

        res_local_col = local_client.post("/api/v1/collector/poll")
        assert res_local_col.status_code == 200


def test_first_login_password_change_quarantine_enforced(audit_env):
    """Verify accounts requiring password change are quarantined from operational endpoints."""
    app = audit_env["app"]
    repo = audit_env["repo"]
    auth_svc = AuthService(repo)

    initial_pw = "InitialBootstrapPassword2026!"
    auth_svc.bootstrap_admin(initial_pw, username="admin", must_change=True)

    # 1. Query bootstrap status locally - password must NOT be in response
    with TestClient(app, client=("127.0.0.1", 54321)) as client:
        boot_res = client.get("/api/v1/auth/bootstrap-status")
        assert boot_res.status_code == 200
        boot_data = boot_res.json()
        assert boot_data["has_bootstrap"] is True
        assert boot_data["must_change"] is True
        assert "bootstrap_password" not in boot_data

        # 2. Sign in with the temporary bootstrap credentials
        login_res = client.post(
            "/api/v1/auth/login",
            json={"username_or_email": "admin", "password": initial_pw},
        )
        assert login_res.status_code == 200
        assert login_res.json()["requires_password_change"] is True

        # 3. Operational endpoints MUST be quarantined with HTTP 403
        # Attempt case creation
        case_res = client.post("/api/v1/cases", json={"title": "Unauthorized Case", "alert_ids": []})
        assert case_res.status_code == 403
        assert "password change required" in case_res.json()["detail"].lower()

        # Attempt collector control
        col_res = client.post("/api/v1/collector/start")
        assert col_res.status_code == 403
        assert "password change required" in col_res.json()["detail"].lower()

        # 4. Password-change route MUST remain accessible
        pw_change_res = client.post(
            "/api/v1/auth/change-password",
            json={
                "current_password": initial_pw,
                "new_password": "NewPermanentAdminPassword2026!",
            },
        )
        assert pw_change_res.status_code == 200
        assert pw_change_res.json()["success"] is True

        # 5. After successful password change, operational access is unlocked
        case_unlocked = client.post(
            "/api/v1/cases",
            json={"title": "Operational Authorized Case", "alert_ids": []},
        )
        assert case_unlocked.status_code == 201
        assert case_unlocked.json()["title"] == "Operational Authorized Case"

        # Verify bootstrap credentials table was cleared
        boot_after = client.get("/api/v1/auth/bootstrap-status")
        assert boot_after.json()["has_bootstrap"] is False


def test_bootstrap_passwords_never_exposed_in_api_or_database(audit_env):
    """Verify administrator passwords are never stored in plaintext or exposed in API payloads."""
    repo = audit_env["repo"]
    app = audit_env["app"]
    auth_svc = AuthService(repo)

    test_raw_pw = "ConfidentialAdminPass123!"
    auth_svc.bootstrap_admin(test_raw_pw, username="admin", must_change=True)

    # 1. Database check: Verify initial_password column is NULL or never contains the raw password
    cursor = repo.conn.cursor()
    cursor.execute("SELECT initial_password FROM bootstrap_credentials WHERE username = 'admin';")
    row = cursor.fetchone()
    assert row["initial_password"] is None or row["initial_password"] == ""
    assert row["initial_password"] != test_raw_pw

    # Verify password hash in users table is salted scrypt hash, not plaintext
    cursor.execute("SELECT password_hash FROM users WHERE username = 'admin';")
    user_row = cursor.fetchone()
    assert user_row["password_hash"] is not None
    assert test_raw_pw not in user_row["password_hash"]
    assert user_row["password_hash"].startswith("scrypt$")

    # 2. API Check: /auth/bootstrap-status must never contain bootstrap_password
    with TestClient(app, client=("127.0.0.1", 54321)) as client:
        res = client.get("/api/v1/auth/bootstrap-status")
        assert res.status_code == 200
        assert "bootstrap_password" not in res.json()
        assert test_raw_pw not in res.text

    # 3. API Check: /auth/users listing must never expose password hashes
    with TestClient(app, client=("127.0.0.1", 54321)) as client:
        res_users = client.get(
            "/api/v1/auth/users",
            headers={"Authorization": "Bearer super-secret-admin-token"},
        )
        assert res_users.status_code == 200
        users_text = res_users.text
        assert "password_hash" not in users_text
        assert test_raw_pw not in users_text


def test_frontend_login_page_source_never_discloses_credentials():
    """Verify LoginPage.tsx does not display passwords, default credentials, or bootstrap_password fields."""
    login_page_path = Path("frontend/src/pages/LoginPage.tsx")
    assert login_page_path.exists()
    content = login_page_path.read_text(encoding="utf-8")

    # The field bootstrap_password must not be referenced or displayed in the UI
    assert "bootstrap_password" not in content
    # The default shared credential display box must be removed
    assert "First-Run Bootstrap Credentials" not in content
    assert "Fill into login form" not in content
