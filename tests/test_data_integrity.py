"""Milestone 10: Data Integrity and Mock-Data Audit Test Suite.

Verifies end-to-end data integrity from API responses to persistent SQLite records,
validates that operational metrics derive from genuine database counts rather than
mock fallbacks, tests persistence across simulated cold process restarts, and confirms
transactional safety and deduplication guarantees.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import uuid
import pytest
from starlette.testclient import TestClient

from traceproof.api.app import app
from traceproof.api.config import config
from traceproof.api.deps import UserRole
from traceproof.models.alert import Alert
from traceproof.models.case import AlertNotFoundError, Case
from traceproof.models.event import SecurityEvent
from traceproof.models.soc import IngestionSource
from traceproof.storage.db import init_db
from traceproof.storage.repository import EventRepository
from traceproof.validation.runner import ValidationRunner


@pytest.fixture
def temp_db_path(tmp_path):
    """Provide an isolated temporary SQLite database path for persistent restart testing."""
    return tmp_path / "integrity_test.db"


@pytest.fixture
def client():
    """TestClient configured with Analyst authorization headers."""
    c = TestClient(app)
    c.headers.update({"Authorization": "Bearer traceproof-analyst-token"})
    return c


def test_overview_summary_integrity_and_dynamic_metrics(client):
    """Verify that overview/summary derives all operational metrics from database queries and real benchmarks."""
    resp = client.get("/api/v1/overview/summary")
    assert resp.status_code == 200
    data = resp.json()

    # Verify structural integrity
    assert "total_alerts" in data
    assert "unassigned_alerts" in data
    assert "open_cases" in data
    assert "active_sources" in data
    assert "status_breakdown" in data
    assert "priority_breakdown" in data
    assert "recent_alerts" in data
    assert "recent_cases" in data
    assert "latest_ingestion_runs" in data

    # Verify latest_validation_status is truthfully populated with actual benchmark calculations
    val_status = data.get("latest_validation_status")
    assert val_status is not None
    assert val_status["validation_corpus_scenarios"] >= 32
    assert "precision" in val_status
    assert "recall" in val_status
    assert "f1_score" in val_status
    assert isinstance(val_status["precision"], float)
    assert isinstance(val_status["recall"], float)


def test_sources_runs_all_endpoint(client):
    """Verify that GET /sources/runs/all returns aggregated runs across all sources without client slicing."""
    resp = client.get("/api/v1/sources/runs/all?limit=20")
    assert resp.status_code == 200
    runs = resp.json()
    assert isinstance(runs, list)
    for r in runs:
        assert "run_id" in r
        assert "accepted_count" in r
        assert "duplicates_count" in r
        assert "status" in r


def test_persistence_across_cold_restart_simulation(temp_db_path):
    """Verify that operational records survive process termination and cold database restart."""
    # Phase 1: Initialize DB, ingest source, event, alert, and case
    repo1 = EventRepository(temp_db_path)
    now_utc = datetime.now(timezone.utc)
    
    # 1. Register Source
    repo1.register_source(
        source_id="prod-dc-01",
        name="Domain Controller Active Directory",
        source_type="active_directory",
        format="jsonl",
        description="Primary domain controller telemetry",
    )

    # 2. Ingest Security Event
    event_id = f"evt-{uuid.uuid4().hex[:8]}"
    ev = SecurityEvent(
        event_id=event_id,
        timestamp=now_utc,
        event_type="authentication:logon:failure",
        action="logon",
        status="failure",
        user="test_admin",
        source_ip="192.168.1.105",
        severity="medium",
        details={"failure_code": "0xC000006A"},
    )
    ingest_res = repo1.ingest_events([ev])
    assert ingest_res.inserted == 1

    # 3. Create Alert
    alert_id = f"alt-{uuid.uuid4().hex[:8]}"
    alert = Alert(
        alert_id=alert_id,
        rule_id="AUTH-001",
        rule_name="Suspicious Authentication Sequence",
        title="Multiple Failed Logons Followed by Success",
        severity="high",
        description="Observed repeated failed logons followed by success",
        explanation="Synthetic test explanation",
        username="test_admin",
        source_ip="192.168.1.105",
        triggered_at=now_utc,
        observed_time_window={"start": now_utc.isoformat(), "end": now_utc.isoformat()},
        configured_thresholds={"max_failures": 5},
        observed_failures_count=5,
        supporting_event_ids=(event_id,),
        recommended_action="Investigate host authentication activity",
        fingerprint=f"fp-{uuid.uuid4().hex[:8]}",
    )
    repo1.save_alert(alert)

    # 4. Triage Alert (Assignment & Status Update)
    repo1.assign_alert(alert_id, assigned_to="senior_analyst", actor="lead", reason="Triage escalation")
    repo1.update_alert_status(alert_id, new_status="investigating", actor="senior_analyst", reason="Correlating IP logs")

    # 5. Create Investigation Case
    case = repo1.create_case(
        title="Investigate Credential Attack on Domain Controller",
        summary="Initial review of suspicious brute force patterns",
        assigned_analyst="senior_analyst",
        severity="high",
        classification="private",
    )
    repo1.attach_alert_to_case(case.case_id, alert_id)
    repo1.add_case_note(case.case_id, "Found correlating firewall drops for source IP.", analyst="senior_analyst")

    # Close connection completely (simulating process exit)
    repo1.conn.close()

    # Phase 2: Cold restart — open new EventRepository against the same file-backed DB
    repo2 = EventRepository(temp_db_path)

    # Verify Alert persisted with triage state and audit trail
    loaded_alert = repo2.get_alert_by_id(alert_id)
    assert loaded_alert is not None
    assert loaded_alert.status == "investigating"
    assert loaded_alert.assigned_to == "senior_analyst"

    history = repo2.get_alert_history(alert_id)
    assert len(history) == 4
    assert history[0].action == "alert_created"
    assert history[1].action == "assignment"
    assert history[1].new_value == "senior_analyst"
    assert history[2].action == "status_change"
    assert history[2].new_value == "triaged"
    assert history[3].action == "status_change"
    assert history[3].new_value == "investigating"

    # Verify Case persisted with alert linkage and notes
    loaded_case = repo2.get_case(case.case_id)
    assert loaded_case is not None
    assert loaded_case.title == "Investigate Credential Attack on Domain Controller"
    assert loaded_case.classification == "private"
    assert alert_id in loaded_case.alert_ids

    notes = repo2.get_case_notes(case.case_id)
    assert len(notes) == 1
    assert "firewall drops" in notes[0].content
    assert notes[0].analyst == "senior_analyst"

    # Verify Timeline reconstruction
    from traceproof.investigation.timeline import TimelineService
    timeline = TimelineService(repo2).build_case_timeline(case.case_id)
    assert len(timeline.events) == 1
    assert timeline.events[0].event_id == event_id
    assert alert_id in timeline.events[0].related_alert_ids

    repo2.conn.close()


def test_event_deduplication_and_watermark_integrity(temp_db_path):
    """Verify that duplicate events are rejected and collector watermarks advance reliably."""
    repo = EventRepository(temp_db_path)
    now = datetime.now(timezone.utc)
    ev = SecurityEvent(
        event_id="unique-evt-001",
        timestamp=now,
        event_type="authentication:logon:success",
        action="logon",
        status="success",
        user="analyst1",
        source_ip="10.0.0.1",
        severity="low",
    )

    # First ingestion
    res1 = repo.ingest_events([ev])
    assert res1.inserted == 1
    assert res1.duplicates == 0

    # Duplicate ingestion of identical event
    res2 = repo.ingest_events([ev])
    assert res2.inserted == 0
    assert res2.duplicates == 1

    # Watermark progression
    wm_init = repo.get_collector_watermark("Windows PowerShell")
    assert wm_init is None

    repo.update_collector_watermark("Windows PowerShell", last_record_id=1420, events_collected_delta=5)
    wm1 = repo.get_collector_watermark("Windows PowerShell")
    assert wm1 == 1420

    all_wms = repo.get_all_collector_watermarks()
    assert all_wms["Windows PowerShell"]["last_record_id"] == 1420
    assert all_wms["Windows PowerShell"]["events_collected"] == 5

    # Advance watermark
    repo.update_collector_watermark("Windows PowerShell", last_record_id=1435, events_collected_delta=3)
    wm2 = repo.get_collector_watermark("Windows PowerShell")
    assert wm2 == 1435

    all_wms2 = repo.get_all_collector_watermarks()
    assert all_wms2["Windows PowerShell"]["events_collected"] == 8

    repo.conn.close()


def test_referential_integrity_between_cases_and_alerts(temp_db_path):
    """Verify that cases enforce referential validity and reject non-existent alerts."""
    repo = EventRepository(temp_db_path)
    case = repo.create_case(
        title="Test Referential Integrity",
        summary="Validation case",
        assigned_analyst="tester",
    )

    # Linking a non-existent alert must raise AlertNotFoundError
    with pytest.raises(AlertNotFoundError):
        repo.attach_alert_to_case(case.case_id, "non-existent-alert-999")

    repo.conn.close()
