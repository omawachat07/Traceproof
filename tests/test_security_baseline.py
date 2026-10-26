"""Comprehensive security baseline test suite for TraceProof API.

Verifies:
- Least-privilege authentication and RBAC enforcement.
- Demo vs Private data isolation (IDOR / BOLA prevention).
- Streaming upload size enforcement (DoS mitigation).
- Path traversal and malicious extension rejection.
- Internal path and database filename disclosure prevention.
- OpenAPI schema / documentation disabling in production mode.
- Input validation boundaries.
"""

import io
import os
from pathlib import Path
import tempfile
import pytest
from starlette.testclient import TestClient

from traceproof.api.app import create_app
from traceproof.api.config import config
from traceproof.api.deps import get_db_path, get_repo, UserRole
from traceproof.storage.db import init_db
from traceproof.storage.repository import EventRepository


@pytest.fixture
def test_env(tmp_path: Path):
    """Create a temporary database and test client with analyst credentials."""
    db_path = tmp_path / "sec_test.db"
    init_db(db_path)
    repo = EventRepository(db_path)

    # Register default sources for test environment
    repo.register_source("source-win-sec", "Windows Security", "windows_event_log", "json")
    repo.register_source("source-linux-auth", "Linux PAM Auth", "auth_log", "json")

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
            "app": app,
        }

    try:
        repo.conn.close()
    except Exception:
        pass


# =====================================================================
# 1. Authentication & RBAC Enforcement Tests
# =====================================================================

def test_unauthenticated_write_rejected_when_anonymous_disabled(test_env, monkeypatch):
    """Verify that write operations are rejected with 403 when anonymous writes are blocked."""
    client = test_env["client"]
    monkeypatch.setenv("TRACEPROOF_ALLOW_ANONYMOUS_WRITES", "false")

    # Attempt case creation without credentials
    res = client.post(
        "/api/v1/cases",
        json={"title": "Unauthorized Case", "summary": "Should be rejected"},
    )
    assert res.status_code == 403
    assert "Write operation prohibited in public demo mode" in res.json()["detail"]


def test_invalid_and_empty_bearer_token_rejected(test_env):
    """Verify that malformed, empty, or unverified Bearer tokens return 401."""
    client = test_env["client"]

    # Malformed Authorization header
    res1 = client.get(
        "/api/v1/health",
        headers={"Authorization": "Basic dXNlcjpwYXNz"},
    )
    assert res1.status_code == 401

    # Empty Bearer token
    res2 = client.get(
        "/api/v1/health",
        headers={"Authorization": "Bearer "},
    )
    assert res2.status_code == 401

    # Unknown / fake token
    res3 = client.get(
        "/api/v1/health",
        headers={"Authorization": "Bearer forged-token-xyz"},
    )
    assert res3.status_code == 401


def test_valid_analyst_and_admin_bearer_tokens_accepted(test_env, monkeypatch):
    """Verify that configured analyst and admin bearer tokens grant appropriate roles."""
    client = test_env["client"]
    monkeypatch.setenv("TRACEPROOF_ALLOW_ANONYMOUS_WRITES", "false")

    # Valid analyst token can create cases
    res = client.post(
        "/api/v1/cases",
        headers={"Authorization": "Bearer traceproof-analyst-token"},
        json={"title": "Analyst Case", "summary": "Authorized analyst investigation"},
    )
    assert res.status_code == 201
    assert res.json()["title"] == "Analyst Case"

    # Analyst cannot perform admin-only source registration
    res_admin_only = client.post(
        "/api/v1/sources",
        headers={"Authorization": "Bearer traceproof-analyst-token"},
        json={
            "source_id": "new-source",
            "source_name": "New Source",
            "source_type": "syslog",
            "format": "json",
        },
    )
    assert res_admin_only.status_code == 403

    # Admin token can perform admin operations
    res_admin = client.post(
        "/api/v1/sources",
        headers={"Authorization": "Bearer traceproof-admin-token"},
        json={
            "source_id": "new-source-admin",
            "source_name": "Admin Registered Source",
            "source_type": "syslog",
            "format": "json",
        },
    )
    assert res_admin.status_code == 201


def test_api_key_header_authentication(test_env, monkeypatch):
    """Verify X-API-Key header authentication works for authorized analysts."""
    client = test_env["client"]
    monkeypatch.setenv("TRACEPROOF_ALLOW_ANONYMOUS_WRITES", "false")

    res = client.post(
        "/api/v1/cases",
        headers={"X-API-Key": "analyst-secret-key"},
        json={"title": "API Key Case", "summary": "Authorized via API key"},
    )
    assert res.status_code == 201
    assert res.json()["title"] == "API Key Case"


def test_spoofed_role_header_ignored_in_production(test_env, monkeypatch):
    """Verify that unauthenticated X-TraceProof-Role is blocked in production."""
    client = test_env["client"]
    monkeypatch.setattr(config, "ENVIRONMENT", "production")
    monkeypatch.setenv("TRACEPROOF_ENV", "production")
    monkeypatch.setenv("TRACEPROOF_ALLOW_ANONYMOUS_WRITES", "false")

    res = client.post(
        "/api/v1/cases",
        headers={"X-TraceProof-Role": "admin"},
        json={"title": "Spoofed Admin Case", "summary": "Should be rejected"},
    )
    assert res.status_code == 403


# =====================================================================
# 2. Demo vs Private Isolation Tests (BOLA / IDOR Prevention)
# =====================================================================

def test_demo_and_private_case_isolation(test_env):
    """Verify that public visitors cannot list or retrieve private cases."""
    repo = test_env["repo"]
    client = test_env["client"]

    # Create one demo case and one private case directly in storage
    demo_case = repo.create_case(
        title="Public Synthetic Demo Incident",
        summary="A synthetic demonstration scenario for public visitors",
        classification="demo",
    )
    private_case = repo.create_case(
        title="Confidential Operational Investigation",
        summary="Classified live customer incident",
        classification="private",
    )

    # 1. Public visitor listing cases should ONLY see the demo case
    res_public_list = client.get("/api/v1/cases")
    assert res_public_list.status_code == 200
    listed_case_ids = [c["case_id"] for c in res_public_list.json()]
    assert demo_case.case_id in listed_case_ids
    assert private_case.case_id not in listed_case_ids

    # 2. Public visitor requesting private case directly receives 404
    res_public_get = client.get(f"/api/v1/cases/{private_case.case_id}")
    assert res_public_get.status_code == 404

    # 3. Public visitor requesting private case timeline, notes, or report receives 404
    assert client.get(f"/api/v1/cases/{private_case.case_id}/timeline").status_code == 404
    assert client.get(f"/api/v1/cases/{private_case.case_id}/notes").status_code == 404
    assert client.get(f"/api/v1/cases/{private_case.case_id}/report").status_code == 404

    # 4. Public visitor CAN view the demo case
    res_demo_get = client.get(f"/api/v1/cases/{demo_case.case_id}")
    assert res_demo_get.status_code == 200
    assert res_demo_get.json()["case"]["case_id"] == demo_case.case_id

    # 5. Authenticated analyst CAN see both demo and private cases
    res_analyst_list = client.get(
        "/api/v1/cases",
        headers={"Authorization": "Bearer traceproof-analyst-token"},
    )
    assert res_analyst_list.status_code == 200
    analyst_case_ids = [c["case_id"] for c in res_analyst_list.json()]
    assert demo_case.case_id in analyst_case_ids
    assert private_case.case_id in analyst_case_ids

    # 6. Authenticated analyst CAN view private case details
    res_analyst_get = client.get(
        f"/api/v1/cases/{private_case.case_id}",
        headers={"Authorization": "Bearer traceproof-analyst-token"},
    )
    assert res_analyst_get.status_code == 200
    assert res_analyst_get.json()["case"]["classification"] == "private"


def test_overview_summary_isolates_private_cases_from_public(test_env):
    """Verify overview summary excludes private cases from public view."""
    repo = test_env["repo"]
    client = test_env["client"]

    repo.create_case(title="Public Demo 1", summary="Demo", classification="demo")
    repo.create_case(title="Private Ops 1", summary="Private", classification="private")

    res_public = client.get("/api/v1/overview/summary")
    assert res_public.status_code == 200
    public_cases = res_public.json()["recent_cases"]
    assert len(public_cases) == 1
    assert public_cases[0]["title"] == "Public Demo 1"


# =====================================================================
# 3. Information Disclosure Prevention Tests
# =====================================================================

def test_database_target_and_filesystem_paths_sanitized(test_env):
    """Verify health and overview endpoints do not disclose raw filesystem paths."""
    client = test_env["client"]

    # Public health check
    res_health_pub = client.get("/api/v1/health")
    assert res_health_pub.status_code == 200
    assert res_health_pub.json()["database_target"] == "isolated_demo"
    assert ".db" not in res_health_pub.json()["database_target"]
    assert "\\" not in res_health_pub.json()["database_target"]
    assert "/" not in res_health_pub.json()["database_target"]

    # Authenticated health check
    res_health_auth = client.get(
        "/api/v1/health",
        headers={"Authorization": "Bearer traceproof-analyst-token"},
    )
    assert res_health_auth.status_code == 200
    assert res_health_auth.json()["database_target"] == "operational_repository"

    # Public overview summary
    res_ov_pub = client.get("/api/v1/overview/summary")
    assert res_ov_pub.status_code == 200
    assert res_ov_pub.json()["database_target"] == "isolated_demo"


def test_production_docs_endpoint_disabled(monkeypatch):
    """Verify that /docs and /redoc are disabled when TRACEPROOF_ENV=production."""
    monkeypatch.setattr(config, "ENVIRONMENT", "production")
    prod_app = create_app()
    prod_client = TestClient(prod_app)

    res_docs = prod_client.get("/docs")
    assert res_docs.status_code == 404

    res_redoc = prod_client.get("/redoc")
    assert res_redoc.status_code == 404


# =====================================================================
# 4. Upload Protection & Input Validation Tests
# =====================================================================

def test_upload_streaming_size_limit_enforced(test_env):
    """Verify that streaming uploads exceeding 5MB are terminated with 413."""
    client = test_env["client"]

    # Create an oversized payload (> 5 MB)
    large_payload = b"x" * (5 * 1024 * 1024 + 1024)

    files = {"file": ("large_attack.json", io.BytesIO(large_payload), "application/json")}
    res = client.post(
        "/api/v1/sources/source-win-sec/ingest",
        headers={"Authorization": "Bearer traceproof-analyst-token"},
        files=files,
    )
    assert res.status_code == 413
    assert "exceeds maximum upload limit" in res.json()["detail"]


def test_disallowed_file_extension_rejected(test_env):
    """Verify that executable or non-json file uploads are rejected."""
    client = test_env["client"]

    files = {"file": ("malicious.exe", io.BytesIO(b"MZ..."), "application/octet-stream")}
    res = client.post(
        "/api/v1/sources/source-win-sec/ingest",
        headers={"Authorization": "Bearer traceproof-analyst-token"},
        files=files,
    )
    assert res.status_code == 400
    assert "Invalid file extension" in res.json()["detail"]


def test_path_traversal_filename_sanitized(test_env):
    """Verify that uploaded filenames with path traversal tokens are sanitized."""
    client = test_env["client"]

    valid_json = b'[{"event_id": "test-1", "timestamp": "2026-03-29T10:00:00Z", "event_type": "authentication", "action": "login", "status": "success", "user": "analyst1", "source_ip": "10.0.0.1", "details": {}}]'
    files = {"file": ("../../../../etc/passwd.json", io.BytesIO(valid_json), "application/json")}

    res = client.post(
        "/api/v1/sources/source-win-sec/ingest",
        headers={"Authorization": "Bearer traceproof-analyst-token"},
        files=files,
    )
    assert res.status_code == 200
    assert res.json()["success"] is True

    # Inspect ingestion runs - verify source_path contains only basename or safe path
    runs_res = client.get("/api/v1/sources/source-win-sec/runs")
    assert runs_res.status_code == 200
    runs = runs_res.json()
    assert len(runs) > 0
    assert ".." not in runs[0]["file_path"]
    assert "/" not in runs[0]["file_path"]
    assert "\\" not in runs[0]["file_path"]


def test_schema_string_length_limits(test_env):
    """Verify Pydantic validation rejects unbounded string inputs."""
    client = test_env["client"]

    # Title exceeds 255 chars
    res = client.post(
        "/api/v1/cases",
        headers={"Authorization": "Bearer traceproof-analyst-token"},
        json={"title": "A" * 300, "summary": "Summary"},
    )
    assert res.status_code == 422


# =====================================================================
# 5. Local Release Readiness, Backup & Cookie Controls (Milestone 14)
# =====================================================================

def test_database_backup_and_integrity_check(test_env, tmp_path):
    """Verify online database backup procedure and SQLite PRAGMA integrity."""
    import sqlite3
    db_path = test_env["db_path"]
    backup_path = tmp_path / "traceproof_online_backup.db"

    # Execute SQLite online backup
    source_conn = sqlite3.connect(str(db_path))
    dest_conn = sqlite3.connect(str(backup_path))
    source_conn.backup(dest_conn)
    dest_conn.close()
    source_conn.close()

    assert backup_path.exists()
    assert backup_path.stat().st_size > 0

    # Verify backup integrity
    verify_conn = sqlite3.connect(str(backup_path))
    cursor = verify_conn.cursor()
    cursor.execute("PRAGMA integrity_check;")
    result = cursor.fetchone()[0]
    verify_conn.close()
    assert result == "ok"


def test_local_first_cors_configuration():
    """Verify that CORS origins are restricted to local loopback and never wildcard with credentials."""
    origins = config.CORS_ORIGINS
    assert len(origins) > 0
    for origin in origins:
        assert origin.startswith("http://localhost:") or origin.startswith("http://127.0.0.1:")
    assert "*" not in origins


def test_session_cookie_security_flags(test_env):
    """Verify session cookie attributes: HttpOnly, SameSite=Lax, and proper scoping."""
    client = test_env["client"]
    res = client.post(
        "/api/v1/auth/register",
        json={
            "username": "auditor_sec_14",
            "email": "auditor14@traceproof.local",
            "password": "CompliantPassword123!",
            "full_name": "Release Readiness Auditor",
        },
    )
    assert res.status_code == 201
    set_cookie_header = res.headers.get("set-cookie", "")
    assert "traceproof_session=" in set_cookie_header
    assert "HttpOnly" in set_cookie_header or "httponly" in set_cookie_header.lower()
    assert "samesite=lax" in set_cookie_header.lower()

