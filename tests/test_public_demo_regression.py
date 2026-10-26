"""Regression tests for public demo isolation, sample ingestion, and error resilience."""

import io
from pathlib import Path
import tempfile
import pytest
from starlette.testclient import TestClient

from traceproof.api.app import create_app
from traceproof.api.config import config
from traceproof.api.deps import get_db_path, get_repo
from traceproof.storage.repository import EventRepository


@pytest.fixture
def regression_env(monkeypatch):
    """Isolated test environment with empty database and anonymous writes disabled."""
    monkeypatch.setenv("TRACEPROOF_ALLOW_ANONYMOUS_WRITES", "false")
    monkeypatch.setenv("TRACEPROOF_ADMIN_TOKEN", "test-admin-token")
    monkeypatch.setenv("TRACEPROOF_ANALYST_TOKEN", "test-analyst-token")

    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "regression_test.db"
        app = create_app(db_path)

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
                "app": app,
            }


def test_public_overview_loads_successfully_on_empty_db(regression_env):
    """1. Public overview loads successfully even on an empty database without throwing 500."""
    client = regression_env["client"]
    res = client.get("/api/v1/overview/summary")
    assert res.status_code == 200
    data = res.json()
    assert data["database_target"] == "isolated_demo"
    assert data["total_alerts"] == 0
    assert data["open_cases"] == 0
    assert isinstance(data["status_breakdown"], dict)
    assert isinstance(data["priority_breakdown"], dict)
    assert isinstance(data["recent_alerts"], list)
    assert len(data["recent_alerts"]) == 0


def test_public_alerts_can_be_retrieved_on_empty_db(regression_env):
    """2. Public alerts can be retrieved on an empty database with a 200 response."""
    client = regression_env["client"]
    res = client.get("/api/v1/alerts")
    assert res.status_code == 200
    data = res.json()
    assert data["total_count"] == 0
    assert data["alerts"] == []


def test_public_synthetic_sample_loading_populates_demo_dataset(regression_env):
    """3 & 4. Loading the synthetic sample creates records only in the demo dataset and alerts appear in UI."""
    client = regression_env["client"]

    # Ingest synthetic sample preset without any authorization header
    res = client.post(
        "/api/v1/sources/auth-collector-01/ingest",
        data={"sample_preset": "auth_bruteforce"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["success"] is True
    assert data["source_id"] == "auth-collector-01"
    assert data["accepted_count"] == 6
    assert data["alerts_generated"] >= 1

    # Overview now reflects newly generated demo alerts
    res_overview = client.get("/api/v1/overview/summary")
    assert res_overview.status_code == 200
    overview = res_overview.json()
    assert overview["total_alerts"] >= 1
    assert overview["database_target"] == "isolated_demo"
    assert len(overview["recent_alerts"]) >= 1

    # Alerts queue now returns the newly generated demo alerts
    res_alerts = client.get("/api/v1/alerts")
    assert res_alerts.status_code == 200
    alerts_data = res_alerts.json()
    assert alerts_data["total_count"] >= 1
    alert_ids = [a["alert_id"] for a in alerts_data["alerts"]]
    assert len(alert_ids) >= 1

    # Alert detail is accessible publicly for forensic review
    res_detail = client.get(f"/api/v1/alerts/{alert_ids[0]}")
    assert res_detail.status_code == 200
    assert res_detail.json()["alert_id"] == alert_ids[0]


def test_protected_operational_writes_remain_barred_to_public(regression_env):
    """5 & 6. Protected writes remain strictly barred to unauthenticated public visitors."""
    client = regression_env["client"]

    # 1. Case creation without credentials -> 403
    res1 = client.post(
        "/api/v1/cases",
        json={"title": "Malicious Case", "summary": "Unauthenticated attempt"},
    )
    assert res1.status_code == 403
    assert "Write operation prohibited in public demo mode" in res1.json()["detail"]

    # 2. Case note addition without credentials -> 403
    res2 = client.post(
        "/api/v1/cases/case-demo-1/notes",
        json={"content": "Malicious note"},
    )
    assert res2.status_code == 403

    # 3. Source registration without admin credentials -> 403
    res3 = client.post(
        "/api/v1/sources",
        json={"source_id": "malicious-src", "source_name": "Bad Source"},
    )
    assert res3.status_code == 403

    # 4. File upload to ingestion endpoint without credentials -> 403
    res4 = client.post(
        "/api/v1/sources/auth-collector-01/ingest",
        files={"file": ("exploit.json", io.BytesIO(b"[]"), "application/json")},
    )
    assert res4.status_code == 403
    assert "Operational file upload mutations require an authorized analyst" in res4.json()["detail"]

    # 5. Empty mutation without sample_preset -> 403
    res5 = client.post(
        "/api/v1/sources/auth-collector-01/ingest",
        data={"random_field": "val"},
    )
    assert res5.status_code == 403

    # 6. Invalid preset name -> 400
    res6 = client.post(
        "/api/v1/sources/auth-collector-01/ingest",
        data={"sample_preset": "nonexistent_preset_xyz"},
    )
    assert res6.status_code == 400
    assert "Unknown sample preset" in res6.json()["detail"]


def test_private_operational_cases_isolated_from_unauthorized_users(regression_env):
    """5. Private operational cases remain completely inaccessible (404) to unauthorized users."""
    client = regression_env["client"]
    analyst_headers = {"Authorization": "Bearer test-analyst-token"}

    # 1. Analyst creates a private customer case
    res_create = client.post(
        "/api/v1/cases",
        json={
            "title": "Confidential Investigation",
            "summary": "Confidential operational incident",
            "classification": "private",
        },
        headers=analyst_headers,
    )
    assert res_create.status_code == 201
    private_case_id = res_create.json()["case_id"]

    # 2. Analyst creates a public demo case
    res_demo = client.post(
        "/api/v1/cases",
        json={
            "title": "Public Demo Scenario",
            "summary": "Public sample incident",
            "classification": "demo",
        },
        headers=analyst_headers,
    )
    assert res_demo.status_code == 201
    demo_case_id = res_demo.json()["case_id"]

    # 3. Analyst can see both cases
    res_analyst_list = client.get("/api/v1/cases", headers=analyst_headers)
    assert res_analyst_list.status_code == 200
    analyst_case_ids = [c["case_id"] for c in res_analyst_list.json()]
    assert private_case_id in analyst_case_ids
    assert demo_case_id in analyst_case_ids

    # 4. Public caller list only contains the demo case (private is filtered out)
    res_public_list = client.get("/api/v1/cases")
    assert res_public_list.status_code == 200
    public_case_ids = [c["case_id"] for c in res_public_list.json()]
    assert demo_case_id in public_case_ids
    assert private_case_id not in public_case_ids

    # 5. Direct access to private case returns 404 Not Found to public caller (BOLA/IDOR protection)
    assert client.get(f"/api/v1/cases/{private_case_id}").status_code == 404
    assert client.get(f"/api/v1/cases/{private_case_id}/timeline").status_code == 404
    assert client.get(f"/api/v1/cases/{private_case_id}/notes").status_code == 404
    assert client.get(f"/api/v1/cases/{private_case_id}/report").status_code == 404

    # 6. Direct access to demo case returns 200 OK to public caller
    assert client.get(f"/api/v1/cases/{demo_case_id}").status_code == 200
    assert client.get(f"/api/v1/cases/{demo_case_id}/timeline").status_code == 200
    assert client.get(f"/api/v1/cases/{demo_case_id}/notes").status_code == 200
    assert client.get(f"/api/v1/cases/{demo_case_id}/report").status_code == 200
