"""Milestone 13: End-to-End SOC Workflow Integration Test Suite.

Validates the complete persisted SOC operations lifecycle:
Local event ingestion -> Normalization -> Detection -> Alert creation ->
Analyst triage -> Case escalation -> Timeline reconstruction -> Analyst notes ->
Report export (JSON & Markdown) -> Safe advisory playbook simulation ->
Cold restart verification -> Access control & isolation guardrails.
"""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import uuid
import pytest
from starlette.testclient import TestClient

from traceproof.api.app import app
from traceproof.api.config import config
from traceproof.detections.engine import DetectionEngine
from traceproof.investigation.reporting import IncidentReportGenerator as ReportGenerator
from traceproof.investigation.timeline import TimelineService
from traceproof.models.alert import Alert
from traceproof.models.case import Case
from traceproof.models.event import SecurityEvent
from traceproof.models.soc import Playbook
from traceproof.soc.playbooks import PlaybookRegistry, simulate_playbook_execution
from traceproof.storage.repository import EventRepository


@pytest.fixture
def temp_soc_db(tmp_path):
    """Provide an isolated file-backed database for end-to-end lifecycle verification."""
    return tmp_path / "soc_workflow_e2e.db"


@pytest.fixture
def analyst_client():
    """TestClient authenticated with Analyst Bearer token."""
    c = TestClient(app)
    c.headers.update({"Authorization": "Bearer traceproof-analyst-token"})
    return c


@pytest.fixture
def public_client():
    """Unauthenticated public visitor client."""
    return TestClient(app)


def test_complete_unbroken_soc_workflow(temp_soc_db):
    """Verify the entire unbroken SOC workflow from raw security event to exported investigation report."""
    repo = EventRepository(temp_soc_db)
    engine = DetectionEngine()
    base_time = datetime(2026, 10, 26, 14, 0, 0, tzinfo=timezone.utc)

    # -------------------------------------------------------------------------
    # Phase 1: Telemetry Collection & Event Ingestion
    # -------------------------------------------------------------------------
    raw_events = [
        SecurityEvent(
            event_id=f"e-auth-fail-{i}",
            timestamp=base_time + timedelta(seconds=i * 5),
            event_type="authentication",
            action="login",
            status="failure",
            user="target_executive",
            source_ip="198.51.100.77",
            destination_ip="10.0.0.5",
            source_port=49210 + i,
            destination_port=443,
            severity="low",
            details={"client": "OutlookWebAccess", "error_code": "0xC000006D"},
        )
        for i in range(5)
    ]
    # Followed by a successful login
    raw_events.append(
        SecurityEvent(
            event_id="e-auth-succ-0",
            timestamp=base_time + timedelta(seconds=35),
            event_type="authentication",
            action="login",
            status="success",
            user="target_executive",
            source_ip="198.51.100.77",
            destination_ip="10.0.0.5",
            source_port=49220,
            destination_port=443,
            severity="low",
            details={"client": "OutlookWebAccess"},
        )
    )

    ingest_result = repo.ingest_events(raw_events)
    assert ingest_result.inserted == 6
    assert ingest_result.duplicates == 0

    # -------------------------------------------------------------------------
    # Phase 2: Autonomous Detection Evaluation
    # -------------------------------------------------------------------------
    detected_alerts = engine.evaluate(raw_events)
    assert len(detected_alerts) == 1
    alert = detected_alerts[0]
    assert alert.rule_id == "AUTH-001"
    assert alert.severity == "medium"
    assert "target_executive" in alert.explanation

    # Persist alert into relational storage
    saved = repo.save_alert(alert)
    assert saved is True

    # -------------------------------------------------------------------------
    # Phase 3: SOC Alert Triage & Assignment
    # -------------------------------------------------------------------------
    # Verify initial status is 'new'
    initial_alert = repo.get_alert_by_id(alert.alert_id)
    assert initial_alert.status == "new"

    # Assign to analyst (triggers automatic transition to 'triaged')
    assigned_alert = repo.assign_alert(
        alert_id=alert.alert_id,
        assigned_to="lead_analyst_sarah",
        actor="soc_supervisor",
        reason="Credential access triage escalation",
    )
    assert assigned_alert.assigned_to == "lead_analyst_sarah"
    assert assigned_alert.status == "triaged"

    # Update lifecycle status to 'investigating'
    triaged_alert = repo.update_alert_status(
        alert_id=alert.alert_id,
        new_status="investigating",
        actor="lead_analyst_sarah",
        reason="Correlating source IP against VPN authentication gateway",
    )
    assert triaged_alert.status == "investigating"

    # -------------------------------------------------------------------------
    # Phase 4: Incident Case Creation & Alert Association
    # -------------------------------------------------------------------------
    case = repo.create_case(
        title="INC-2026-1026: Suspicious Auth Sequence on Executive Mailbox",
        summary="Automated detection flagged 5 failed attempts followed by success from untrusted IP.",
        status="open",
        severity="high",
        classification="private",
        assigned_analyst="lead_analyst_sarah",
    )
    assert case.case_id.startswith("case-")
    assert case.classification == "private"

    # Attach alert to case
    attached = repo.attach_alert_to_case(case.case_id, alert.alert_id)
    assert attached is True

    case_alerts = repo.get_case_alerts(case.case_id)
    assert len(case_alerts) == 1
    assert case_alerts[0].alert_id == alert.alert_id

    # -------------------------------------------------------------------------
    # Phase 5: Evidence Timeline Reconstruction
    # -------------------------------------------------------------------------
    timeline_service = TimelineService(repo)
    timeline = timeline_service.build_case_timeline(case.case_id)
    assert timeline.total_events == 6
    assert timeline.total_alerts == 1
    # Check chronological order (ascending timestamps)
    for i in range(len(timeline.events) - 1):
        assert timeline.events[i].timestamp <= timeline.events[i + 1].timestamp

    # -------------------------------------------------------------------------
    # Phase 6: Analyst Collaborative Notes
    # -------------------------------------------------------------------------
    note1 = repo.add_case_note(
        case.case_id,
        "Source IP 198.51.100.77 traced to an external commercial VPN exit node.",
        analyst="lead_analyst_sarah",
    )
    note2 = repo.add_case_note(
        case.case_id,
        "Contacted executive via out-of-band channel; confirmed they did NOT attempt this logon.",
        analyst="lead_analyst_sarah",
    )
    notes = repo.get_case_notes(case.case_id)
    assert len(notes) == 2
    assert "VPN exit node" in notes[0].content
    assert "out-of-band" in notes[1].content

    # -------------------------------------------------------------------------
    # Phase 7: Executive Report Generation & Export
    # -------------------------------------------------------------------------
    report_gen = ReportGenerator(repo)
    json_report = report_gen.generate_json_report(case.case_id)
    assert json_report["case"]["case_id"] == case.case_id
    assert json_report["case"]["title"] == case.title
    assert len(json_report["alerts_summary"]) == 1
    assert len(json_report["analyst_notes"]) == 2
    assert len(json_report["timeline"]["events"]) == 6

    markdown_report = report_gen.generate_markdown_report(case.case_id)
    assert "Incident Investigation Report" in markdown_report
    assert case.case_id in markdown_report
    assert "lead_analyst_sarah" in markdown_report
    assert "198.51.100.77" in markdown_report

    # -------------------------------------------------------------------------
    # Phase 8: Safe Advisory Playbook Simulation
    # -------------------------------------------------------------------------
    registry = PlaybookRegistry()
    auth_playbooks = registry.find_playbooks_for_rule("AUTH-001")
    assert len(auth_playbooks) > 0
    pb = auth_playbooks[0]

    # Execute simulation with mandatory human approval
    sim_result = simulate_playbook_execution(
        playbook=pb,
        alert=alert,
        analyst="lead_analyst_sarah",
        approved=True,
    )
    assert sim_result.playbook_id == pb.playbook_id
    assert sim_result.alert_id == alert.alert_id
    assert sim_result.approved is True
    # Confirm safety guarantee: all containment steps marked non-destructive
    for step in sim_result.simulated_actions:
        assert step["live_execution_prevented"] is True

    # Persist simulation run
    repo.record_playbook_run(sim_result)
    persisted_runs = repo.list_playbook_runs(alert.alert_id)
    assert len(persisted_runs) == 1
    assert persisted_runs[0].run_id == sim_result.run_id

    # -------------------------------------------------------------------------
    # Phase 9: Cold Restart & Persistence Verification
    # -------------------------------------------------------------------------
    repo.conn.close()

    # Re-open fresh repository against the file-backed SQLite database
    fresh_repo = EventRepository(temp_soc_db)

    # 1. Alert state intact
    reloaded_alert = fresh_repo.get_alert_by_id(alert.alert_id)
    assert reloaded_alert is not None
    assert reloaded_alert.status == "investigating"
    assert reloaded_alert.assigned_to == "lead_analyst_sarah"

    # 2. Complete audit trail intact
    history = fresh_repo.get_alert_history(alert.alert_id)
    assert len(history) == 5
    assert history[0].action == "alert_created"
    assert history[1].action == "assignment"
    assert history[2].action == "status_change"
    assert history[3].action == "status_change"
    assert history[4].action == "playbook_simulated"

    # 3. Case and notes intact
    reloaded_case = fresh_repo.get_case(case.case_id)
    assert reloaded_case is not None
    assert reloaded_case.title == case.title
    assert alert.alert_id in reloaded_case.alert_ids

    reloaded_notes = fresh_repo.get_case_notes(case.case_id)
    assert len(reloaded_notes) == 2

    # 4. Timeline reconstruction identical
    fresh_timeline = TimelineService(fresh_repo).build_case_timeline(case.case_id)
    assert fresh_timeline.total_events == 6

    # 5. Playbook runs intact
    reloaded_runs = fresh_repo.list_playbook_runs(alert.alert_id)
    assert len(reloaded_runs) == 1
    assert reloaded_runs[0].run_id == sim_result.run_id

    fresh_repo.conn.close()


def test_rbac_and_private_case_isolation_guards(analyst_client, public_client, monkeypatch):
    """Verify that private operational cases and privileged writes remain protected."""
    # Ensure anonymous writes are rejected as in public/production mode
    monkeypatch.setenv("TRACEPROOF_ALLOW_ANONYMOUS_WRITES", "false")

    # 1. Public unauthenticated visitor cannot mutate alert status
    unauth_patch = public_client.patch(
        "/api/v1/alerts/alt-fake-id/status",
        json={"status": "resolved", "analyst": "intruder", "reason": "Bypass attempt"},
    )
    assert unauth_patch.status_code in (401, 403)

    # 2. Public visitor cannot create cases
    unauth_create_case = public_client.post(
        "/api/v1/cases",
        json={"title": "Unauthorized Case", "summary": "Bypass", "severity": "critical"},
    )
    assert unauth_create_case.status_code in (401, 403)

    # 3. Create private operational case using authenticated analyst client
    auth_case_res = analyst_client.post(
        "/api/v1/cases",
        json={
            "title": "Private Operational Investigation 998",
            "summary": "Confidential customer breach analysis",
            "severity": "critical",
            "classification": "private",
        },
    )
    assert auth_case_res.status_code == 201
    private_case_id = auth_case_res.json()["case_id"]

    # 4. Public visitor receives 404 for direct access to private case (BOLA / IDOR protection)
    public_case_res = public_client.get(f"/api/v1/cases/{private_case_id}")
    assert public_case_res.status_code == 404

    # 5. Public visitor receives 404 for private case timeline and notes
    public_timeline = public_client.get(f"/api/v1/cases/{private_case_id}/timeline")
    assert public_timeline.status_code == 404

    public_notes = public_client.get(f"/api/v1/cases/{private_case_id}/notes")
    assert public_notes.status_code == 404

    public_report = public_client.get(f"/api/v1/cases/{private_case_id}/report")
    assert public_report.status_code == 404

    # 6. Authenticated analyst can view private case details and report
    analyst_case_res = analyst_client.get(f"/api/v1/cases/{private_case_id}")
    assert analyst_case_res.status_code == 200
    assert analyst_case_res.json()["case"]["title"] == "Private Operational Investigation 998"
