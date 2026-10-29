"""Automated tests for TraceProof FastAPI REST API endpoints."""

from pathlib import Path
import pytest
from starlette.testclient import TestClient

from traceproof.api.app import create_app
from traceproof.api.config import APIConfig, config
from traceproof.api.deps import get_db_path, get_repo
from traceproof.storage.repository import EventRepository


@pytest.fixture
def test_db_path(tmp_path: Path) -> Path:
    """Provide temporary SQLite database path."""
    return tmp_path / "test_api.db"


@pytest.fixture
def repo(test_db_path: Path) -> EventRepository:
    """Provide EventRepository on temporary database."""
    return EventRepository(test_db_path)


@pytest.fixture
def client(test_db_path: Path, repo: EventRepository) -> TestClient:
    """Provide FastAPI TestClient wired to the temporary database."""
    app = create_app(test_db_path)

    def override_db_path():
        return test_db_path

    def override_repo():
        r = EventRepository(test_db_path)
        try:
            yield r
        finally:
            try:
                r.conn.close()
            except Exception:
                pass

    app.dependency_overrides[get_db_path] = override_db_path
    app.dependency_overrides[get_repo] = override_repo

    with TestClient(app) as test_client:
        yield test_client


def test_health_endpoint(client: TestClient):
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert "version" in data
    assert "database_target" in data


def test_overview_summary_endpoint(client: TestClient, repo: EventRepository):
    # Register source and ingest a sample to have non-zero data
    repo.register_source("SRC-TEST", "Test Source", "synthetic", "json")
    repo.ingest_file_with_telemetry("data/samples/auth_bruteforce_sample.json", "SRC-TEST")

    resp = client.get("/api/v1/overview/summary")
    assert resp.status_code == 200
    data = resp.json()
    assert data["active_sources"] >= 1
    assert "status_breakdown" in data
    assert "priority_breakdown" in data
    assert "severity_breakdown" in data


def test_alerts_list_and_filtering(client: TestClient, repo: EventRepository):
    repo.register_source("SRC-TEST-2", "Test Source 2", "synthetic", "json")
    repo.ingest_file_with_telemetry("data/samples/auth_bruteforce_sample.json", "SRC-TEST-2")

    # Evaluate rules to generate alert
    from traceproof.detections.engine import DetectionEngine
    events = repo.get_events()
    alerts = DetectionEngine().evaluate(events)
    for a in alerts:
        repo.save_alert(a)

    # 1. List all
    resp = client.get("/api/v1/alerts")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_count"] >= 1
    alert_id = data["alerts"][0]["alert_id"]

    # 2. Filter by status
    resp_filtered = client.get("/api/v1/alerts?status=new")
    assert resp_filtered.status_code == 200
    assert any(a["alert_id"] == alert_id for a in resp_filtered.json()["alerts"])

    # 3. Filter by nonexistent status
    resp_empty = client.get("/api/v1/alerts?status=resolved")
    assert resp_empty.status_code == 200
    assert len(resp_empty.json()["alerts"]) == 0

    # 4. Search filter
    resp_search = client.get("/api/v1/alerts?search=secops_admin")
    assert resp_search.status_code == 200
    assert len(resp_search.json()["alerts"]) >= 1


def test_alert_detail_and_lifecycle(client: TestClient, repo: EventRepository):
    repo.register_source("SRC-TEST-3", "Test Source 3", "synthetic", "json")
    repo.ingest_file_with_telemetry("data/samples/auth_bruteforce_sample.json", "SRC-TEST-3")

    from traceproof.detections.engine import DetectionEngine
    events = repo.get_events()
    for a in DetectionEngine().evaluate(events):
        repo.save_alert(a)

    alerts = repo.get_alerts()
    assert len(alerts) >= 1
    alert_id = alerts[0].alert_id

    # Get detail
    resp = client.get(f"/api/v1/alerts/{alert_id}")
    assert resp.status_code == 200
    detail = resp.json()
    assert detail["alert_id"] == alert_id
    assert len(detail["supporting_events"]) >= 1
    assert len(detail["history"]) >= 1

    # Nonexistent alert
    resp_404 = client.get("/api/v1/alerts/alt-nonexistent-123")
    assert resp_404.status_code == 404

    # Assign alert (auto-triages from new -> triaged)
    resp_assign = client.patch(
        f"/api/v1/alerts/{alert_id}/assign",
        json={"assigned_to": "analyst_bob", "actor": "shift_lead", "reason": "Assigned to Bob"},
    )
    assert resp_assign.status_code == 200
    assert resp_assign.json()["assigned_to"] == "analyst_bob"
    assert resp_assign.json()["status"] == "triaged"

    # Status transition triaged -> investigating
    resp_stat = client.patch(
        f"/api/v1/alerts/{alert_id}/status",
        json={"status": "investigating", "analyst": "analyst_bob", "reason": "Forensic timeline review"},
    )
    assert resp_stat.status_code == 200
    assert resp_stat.json()["status"] == "investigating"

    # Invalid status transition (investigating -> new is forbidden)
    resp_invalid = client.patch(
        f"/api/v1/alerts/{alert_id}/status",
        json={"status": "new", "analyst": "analyst_bob"},
    )
    assert resp_invalid.status_code == 400

    # Check audit history
    resp_hist = client.get(f"/api/v1/alerts/{alert_id}/history")
    assert resp_hist.status_code == 200
    actions = [h["action"] for h in resp_hist.json()]
    assert "assignment" in actions
    assert "status_change" in actions


def test_cases_full_workflow(client: TestClient, repo: EventRepository):
    repo.register_source("SRC-TEST-4", "Test Source 4", "synthetic", "json")
    repo.ingest_file_with_telemetry("data/samples/auth_bruteforce_sample.json", "SRC-TEST-4")

    from traceproof.detections.engine import DetectionEngine
    events = repo.get_events()
    for a in DetectionEngine().evaluate(events):
        repo.save_alert(a)
    alerts = repo.get_alerts()
    alert_id = alerts[0].alert_id

    # 1. Create case
    resp_create = client.post(
        "/api/v1/cases",
        json={
            "title": "Investigate Brute Force Alert",
            "summary": "Escalated from queue",
            "alert_ids": [alert_id],
            "analyst": "secops_lead",
            "severity": "high",
        },
    )
    assert resp_create.status_code == 201
    case_data = resp_create.json()
    case_id = case_data["case_id"]
    assert case_data["title"] == "Investigate Brute Force Alert"
    assert alert_id in case_data["alert_ids"]

    # 2. Get case detail
    resp_get = client.get(f"/api/v1/cases/{case_id}")
    assert resp_get.status_code == 200
    assert len(resp_get.json()["alerts"]) == 1

    # 3. Add case note
    resp_note = client.post(
        f"/api/v1/cases/{case_id}/notes",
        json={"content": "Confirmed IP belongs to foreign VPS host.", "analyst": "analyst_bob"},
    )
    assert resp_note.status_code == 201
    assert resp_note.json()["content"] == "Confirmed IP belongs to foreign VPS host."

    # 4. Get case timeline
    resp_tl = client.get(f"/api/v1/cases/{case_id}/timeline")
    assert resp_tl.status_code == 200
    assert resp_tl.json()["total_events"] >= 1

    # 5. Export markdown report
    resp_rep_md = client.get(f"/api/v1/cases/{case_id}/report?format=markdown")
    assert resp_rep_md.status_code == 200
    assert "Incident Investigation Report" in resp_rep_md.json()["content"]

    # 6. Export json report
    resp_rep_json = client.get(f"/api/v1/cases/{case_id}/report?format=json")
    assert resp_rep_json.status_code == 200
    assert resp_rep_json.json()["filename"].endswith(".json")


def test_detections_and_validation_api(client: TestClient):
    # 1. Rules catalogue
    resp_rules = client.get("/api/v1/detections/rules")
    assert resp_rules.status_code == 200
    rules = resp_rules.json()
    assert len(rules) >= 4
    rule_ids = [r["rule_id"] for r in rules]
    assert "AUTH-001" in rule_ids
    assert "PROC-001" in rule_ids
    assert "USER-001" in rule_ids

    # 2. Run validation suite
    resp_val = client.post("/api/v1/detections/validate")
    assert resp_val.status_code == 200
    val_data = resp_val.json()
    assert val_data["overall_passed"] is True
    assert val_data["total_scenarios"] == 32
    assert len(val_data["rule_metrics"]) >= 4

    # 3. Filtered validation
    resp_filter_val = client.post("/api/v1/detections/validate", json={"rule_filter": "AUTH-001"})
    assert resp_filter_val.status_code == 200
    assert resp_filter_val.json()["overall_passed"] is True


def test_sources_and_sample_ingestion(client: TestClient):
    # 1. Register source
    resp_reg = client.post(
        "/api/v1/sources",
        json={
            "source_id": "SRC-CORP-AZURE",
            "source_name": "Azure AD Audit Logs",
            "source_type": "synthetic",
            "format": "json",
            "description": "Entra ID tenant sign-in logs",
        },
    )
    assert resp_reg.status_code == 201
    assert resp_reg.json()["source_id"] == "SRC-CORP-AZURE"

    # 2. Ingest via sample preset
    resp_ingest = client.post(
        "/api/v1/sources/SRC-CORP-AZURE/ingest",
        data={"sample_preset": "auth_bruteforce"},
    )
    assert resp_ingest.status_code == 200
    data = resp_ingest.json()
    assert data["accepted_count"] == 6
    assert data["alerts_generated"] >= 1

    # 3. List source runs
    resp_runs = client.get("/api/v1/sources/SRC-CORP-AZURE/runs")
    assert resp_runs.status_code == 200
    assert len(resp_runs.json()) >= 1


def test_playbooks_api(client: TestClient, repo: EventRepository):
    # 1. List playbooks
    resp_list = client.get("/api/v1/playbooks")
    assert resp_list.status_code == 200
    pb_list = resp_list.json()
    assert len(pb_list) >= 2
    pb_ids = [p["playbook_id"] for p in pb_list]
    assert "PB-AUTH-001" in pb_ids
    assert "PB-PROC-001" in pb_ids

    # 2. Preview playbook
    resp_prev = client.get("/api/v1/playbooks/PB-AUTH-001")
    assert resp_prev.status_code == 200
    assert len(resp_prev.json()["steps"]) == 5

    # 3. Ingest and create alert for simulation
    repo.register_source("SRC-PB-TEST", "PB Test", "synthetic", "json")
    repo.ingest_file_with_telemetry("data/samples/auth_bruteforce_sample.json", "SRC-PB-TEST")
    from traceproof.detections.engine import DetectionEngine
    events = repo.get_events()
    for a in DetectionEngine().evaluate(events):
        repo.save_alert(a)
    alert = repo.get_alerts()[0]

    # 4. Simulation rejected without human approval
    resp_no_app = client.post(
        "/api/v1/playbooks/PB-AUTH-001/simulate",
        json={"alert_id": alert.alert_id, "human_approved": False},
    )
    assert resp_no_app.status_code == 400

    # 5. Simulation succeeds with human approval
    resp_sim = client.post(
        "/api/v1/playbooks/PB-AUTH-001/simulate",
        json={"alert_id": alert.alert_id, "operator": "analyst_alice", "human_approved": True},
    )
    assert resp_sim.status_code == 200
    sim_data = resp_sim.json()
    assert sim_data["status"] == "SIMULATED"
    assert len(sim_data["step_results"]) == 5
    assert all(s["simulated"] is True for s in sim_data["step_results"])
    assert all(s["live_action_prevented"] is True for s in sim_data["step_results"])

    # 6. List playbook runs
    resp_runs = client.get("/api/v1/playbooks/runs")
    assert resp_runs.status_code == 200
    assert len(resp_runs.json()) >= 1


def test_least_privilege_rbac_and_demo_mode_guardrails(client: TestClient, repo: EventRepository, monkeypatch):
    """Verify least-privilege access model and public demo read-only guardrails."""
    from traceproof.api.config import config

    # Force demo mode with anonymous writes disabled
    monkeypatch.setattr(APIConfig, "ALLOW_ANONYMOUS_WRITES", False)

    # Ingest baseline telemetry
    repo.register_source("SRC-DEMO-LOCK", "Demo Source", "synthetic", "json")
    repo.ingest_file_with_telemetry("data/samples/auth_bruteforce_sample.json", "SRC-DEMO-LOCK")
    from traceproof.detections.engine import DetectionEngine
    events = repo.get_events()
    for a in DetectionEngine().evaluate(events):
        repo.save_alert(a)
    alert = repo.get_alerts()[0]

    # 1. Public Visitor: GET requests must succeed without credentials
    resp_get_alerts = client.get("/api/v1/alerts")
    assert resp_get_alerts.status_code == 200

    resp_get_cases = client.get("/api/v1/cases")
    assert resp_get_cases.status_code == 200

    resp_get_sources = client.get("/api/v1/sources")
    assert resp_get_sources.status_code == 200

    # 2. Public Visitor: Mutation write attempts must be blocked with 403 Forbidden
    resp_anon_assign = client.patch(
        f"/api/v1/alerts/{alert.alert_id}/assign",
        json={"assigned_to": "analyst_anon"},
    )
    assert resp_anon_assign.status_code == 403
    assert "public demo mode" in resp_anon_assign.json()["detail"].lower()

    resp_anon_case = client.post(
        "/api/v1/cases",
        json={"title": "Unauthorized Public Case", "alert_ids": [alert.alert_id]},
    )
    assert resp_anon_case.status_code == 403

    resp_anon_source = client.post(
        "/api/v1/sources",
        json={
            "source_id": "SRC-ANON",
            "source_name": "Unauthorized Source",
            "source_type": "synthetic",
            "format": "json",
        },
    )
    assert resp_anon_source.status_code == 403

    # 3. Authorized Analyst: Can perform operational mutations
    analyst_headers = {"X-TraceProof-Role": "analyst"}
    resp_analyst_assign = client.patch(
        f"/api/v1/alerts/{alert.alert_id}/assign",
        json={"assigned_to": "analyst_alice", "actor": "shift_lead"},
        headers=analyst_headers,
    )
    assert resp_analyst_assign.status_code == 200
    assert resp_analyst_assign.json()["assigned_to"] == "analyst_alice"

    # Analyst cannot register new sources (requires admin)
    resp_analyst_source = client.post(
        "/api/v1/sources",
        json={
            "source_id": "SRC-ANALYST-FAIL",
            "source_name": "Analyst Source",
            "source_type": "synthetic",
            "format": "json",
        },
        headers=analyst_headers,
    )
    assert resp_analyst_source.status_code == 403

    # 4. Administrator: Can register sources
    admin_headers = {"X-TraceProof-Role": "admin"}
    resp_admin_source = client.post(
        "/api/v1/sources",
        json={
            "source_id": "SRC-ADMIN-SUCCESS",
            "source_name": "Admin Registered Source",
            "source_type": "synthetic",
            "format": "json",
        },
        headers=admin_headers,
    )
    assert resp_admin_source.status_code == 201

