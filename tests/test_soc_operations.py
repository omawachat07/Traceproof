"""Automated tests for SOC Operations Integration (Milestone 6)."""

import dataclasses
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import pytest

from traceproof.detections.auth_sequence import SuspiciousAuthSequenceRule
from traceproof.detections.engine import DetectionEngine
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent
from traceproof.models.soc import (
    ALLOWED_ALERT_TRANSITIONS,
    VALID_ALERT_STATUSES,
    InvalidAlertStatusTransitionError,
)
from traceproof.soc.playbooks import PlaybookRegistry, simulate_playbook_execution
from traceproof.soc.prioritization import calculate_alert_priority
from traceproof.soc.triage import SOCTriageService
from traceproof.storage.db import init_db
from traceproof.storage.repository import EventRepository


def create_sample_alert(
    alert_id: str = "alt-sample-01",
    rule_id: str = "AUTH-001",
    severity: str = "medium",
    username: str = "target_user",
    source_ip: str = "192.168.1.100",
    failures_count: int = 5,
    observed_window: dict = None,
) -> Alert:
    a = Alert.create(
        rule_id=rule_id,
        rule_name="Sample Rule Name",
        title=f"Sample Alert for {username}",
        severity=severity,
        description="Sample alert description",
        explanation="Sample alert explanation",
        username=username,
        source_ip=source_ip,
        triggered_at=datetime(2026, 10, 26, 10, 0, 0, tzinfo=timezone.utc),
        observed_time_window=observed_window or {"window_seconds": 60.0},
        configured_thresholds={"threshold": 5},
        observed_failures_count=failures_count,
        supporting_event_ids=["ev-1", "ev-2"],
        recommended_action="Review authentication telemetry and user activity.",
    )
    if alert_id:
        return dataclasses.replace(a, alert_id=alert_id, fingerprint=f"fp-{alert_id}")
    return a


# =============================================================================
# TASK 1 & 4: ALERT LIFECYCLE & STATE TRANSITIONS
# =============================================================================

def test_alert_lifecycle_valid_transitions():
    repo = EventRepository(":memory:")
    alert = create_sample_alert()
    repo.save_alert(alert)

    # Initial state is "new"
    loaded = repo.get_alert_by_id(alert.alert_id)
    assert loaded is not None
    assert loaded.status == "new"

    # Transition 1: new -> triaged
    a1 = repo.update_alert_status(alert.alert_id, "triaged", actor="soc_l1", reason="Initial triage check")
    assert a1.status == "triaged"
    assert a1.disposition_reason == "Initial triage check"

    # Transition 2: triaged -> investigating
    a2 = repo.update_alert_status(alert.alert_id, "investigating", actor="soc_l2", reason="Deep-dive started")
    assert a2.status == "investigating"

    # Transition 3: investigating -> escalated
    a3 = repo.update_alert_status(alert.alert_id, "escalated", actor="soc_lead", reason="Escalating to incident response")
    assert a3.status == "escalated"

    # Transition 4: escalated -> resolved
    a4 = repo.update_alert_status(alert.alert_id, "resolved", actor="ir_analyst", reason="Host remediated")
    assert a4.status == "resolved"

    # Transition 5: resolved -> investigating (re-open)
    a5 = repo.update_alert_status(alert.alert_id, "investigating", actor="soc_l2", reason="New suspicious telemetry observed")
    assert a5.status == "investigating"

    # Transition 6: investigating -> false_positive
    a6 = repo.update_alert_status(alert.alert_id, "false_positive", actor="soc_lead", reason="Authorized pen-test scan confirmed")
    assert a6.status == "false_positive"

    # Verify audit history
    history = repo.get_alert_history(alert.alert_id)
    assert len(history) == 7  # 1 initial creation + 6 status transitions
    assert history[0].action == "alert_created"
    assert history[1].new_value == "triaged"
    assert history[2].new_value == "investigating"
    assert history[3].new_value == "escalated"
    assert history[4].new_value == "resolved"
    assert history[5].new_value == "investigating"
    assert history[6].new_value == "false_positive"


def test_alert_lifecycle_invalid_transitions():
    repo = EventRepository(":memory:")
    alert = create_sample_alert()
    repo.save_alert(alert)

    # Invalid: new -> resolved directly is forbidden
    with pytest.raises(InvalidAlertStatusTransitionError) as exc_info:
        repo.update_alert_status(alert.alert_id, "resolved")
    assert "Invalid alert status transition from 'new' to 'resolved'" in str(exc_info.value)

    # Invalid: non-existent status
    with pytest.raises(ValueError):
        repo.update_alert_status(alert.alert_id, "not_a_status")


def test_alert_assignment_and_auto_triage():
    repo = EventRepository(":memory:")
    alert = create_sample_alert()
    repo.save_alert(alert)

    # Assigning an alert in 'new' status should auto-triage to 'triaged'
    updated = repo.assign_alert(alert.alert_id, assigned_to="analyst_bob", actor="shift_lead", reason="Queue assignment")
    assert updated.assigned_to == "analyst_bob"
    assert updated.status == "triaged"

    history = repo.get_alert_history(alert.alert_id)
    # Creation + assignment + auto status change
    assert any(h.action == "assignment" and h.new_value == "analyst_bob" for h in history)
    assert any(h.action == "status_change" and h.new_value == "triaged" for h in history)


# =============================================================================
# TASK 2: ALERT QUEUE PRIORITIZATION & FILTERING
# =============================================================================

def test_alert_prioritization_logic():
    # 1. PROC-001 shadow copy deletion -> P1
    a_shadow = create_sample_alert(
        alert_id="a1",
        rule_id="PROC-001",
        observed_window={"matched_indicator": "vssadmin delete shadows"},
    )
    prio, reason = calculate_alert_priority(a_shadow)
    assert prio == "P1"
    assert "recovery inhibition" in reason.lower()

    # 2. PROC-001 certutil download -> P2
    a_certutil = create_sample_alert(
        alert_id="a2",
        rule_id="PROC-001",
        observed_window={"matched_indicator": "certutil -urlcache"},
    )
    prio, reason = calculate_alert_priority(a_certutil)
    assert prio == "P2"
    assert "ingress tool transfer" in reason.lower()

    # 3. AUTH-001 against admin account -> P1
    a_admin = create_sample_alert(
        alert_id="a3",
        rule_id="AUTH-001",
        username="domain_admin",
    )
    prio, reason = calculate_alert_priority(a_admin)
    assert prio == "P1"
    assert "privileged identity" in reason.lower()

    # 4. AUTH-001 against regular user -> P3
    a_user = create_sample_alert(
        alert_id="a4",
        rule_id="AUTH-001",
        username="john_doe",
    )
    prio, reason = calculate_alert_priority(a_user)
    assert prio == "P3"

    # 5. AUTH-002 with >= 6 accounts -> P2
    a_spray = create_sample_alert(
        alert_id="a5",
        rule_id="AUTH-002",
        observed_window={"distinct_users_count": 8},
    )
    prio, reason = calculate_alert_priority(a_spray)
    assert prio == "P2"
    assert "high-volume" in reason.lower()


def test_alert_queue_filtering_and_sorting():
    repo = EventRepository(":memory:")
    # Seed 3 distinct alerts
    a1 = create_sample_alert("alt-1", rule_id="AUTH-001", severity="high", username="alice", source_ip="10.0.0.1")
    a2 = create_sample_alert("alt-2", rule_id="AUTH-002", severity="medium", username="bob", source_ip="10.0.0.2")
    a3 = create_sample_alert("alt-3", rule_id="PROC-001", severity="high", username="charlie", source_ip="10.0.0.3")

    repo.save_alert(a1)
    repo.save_alert(a2)
    repo.save_alert(a3)

    repo.update_alert_status("alt-2", "triaged")
    repo.assign_alert("alt-1", "analyst_alice")

    # Filter by rule
    res_rule = repo.get_alerts(rule_id="AUTH-001")
    assert len(res_rule) == 1
    assert res_rule[0].alert_id == "alt-1"

    # Filter by status
    res_status = repo.get_alerts(status="triaged")
    # alt-1 was auto-triaged by assign, alt-2 was explicitly triaged
    assert len(res_status) == 2

    # Filter by user
    res_user = repo.get_alerts(username="bob")
    assert len(res_user) == 1
    assert res_user[0].username == "bob"

    # Filter by unassigned
    res_unassigned = repo.get_alerts(assigned_to="unassigned")
    assert any(a.alert_id == "alt-2" for a in res_unassigned)
    assert all(a.alert_id != "alt-1" for a in res_unassigned)

    # Sorting
    res_desc = repo.get_alerts(sort_by="alert_id", sort_order="DESC")
    assert [a.alert_id for a in res_desc] == ["alt-3", "alt-2", "alt-1"]


def test_alert_summary_aggregation():
    repo = EventRepository(":memory:")
    a1 = create_sample_alert("alt-s1", rule_id="AUTH-001", severity="high")
    a2 = create_sample_alert("alt-s2", rule_id="AUTH-002", severity="medium")
    repo.save_alert(a1)
    repo.save_alert(a2)
    repo.update_alert_status("alt-s1", "investigating")

    summary = repo.get_alert_summary()
    assert summary["total_alerts"] == 2
    assert summary["by_status"]["investigating"] == 1
    assert summary["by_status"]["new"] == 1
    assert summary["by_rule"]["AUTH-001"] == 1
    assert summary["by_rule"]["AUTH-002"] == 1


# =============================================================================
# TASK 3: SOURCE REGISTRY AND INGESTION TELEMETRY
# =============================================================================

def test_source_registration_and_listing():
    repo = EventRepository(":memory:")
    src = repo.register_source(
        source_id="src-ad-01",
        name="Active Directory Domain Controller Security Log",
        source_type="syslog",
        format="json",
        description="Domain auth events from DC01",
    )
    assert src.source_id == "src-ad-01"
    assert src.most_recent_status == "never_run"

    sources = repo.list_sources()
    assert len(sources) == 1
    assert sources[0].source_id == "src-ad-01"


def test_ingest_file_with_telemetry_and_idempotency(tmp_path):
    repo = EventRepository(":memory:")
    repo.register_source("src-test", "Test Source", "file", "json")

    # Sample file with 2 valid events and 1 malformed record
    sample_content = json.dumps([
        {
            "event_id": "ev-val-1",
            "timestamp": "2026-10-26T10:00:00Z",
            "event_type": "authentication",
            "action": "login",
            "status": "failure",
            "user": "test_user",
            "source_ip": "10.0.0.1",
        },
        {
            "event_id": "ev-val-2",
            "timestamp": "2026-10-26T10:00:10Z",
            "event_type": "authentication",
            "action": "login",
            "status": "failure",
            "user": "test_user",
            "source_ip": "10.0.0.1",
        },
        {
            "event_id": "ev-bad-1",
            "timestamp": "",  # Missing timestamp
            "event_type": "authentication",
            "action": "login",
            "status": "failure",
            "user": "test_user",
            "source_ip": "10.0.0.1",
        },
    ])
    log_file = tmp_path / "test_events.json"
    log_file.write_text(sample_content, encoding="utf-8")

    # First ingestion run
    run1 = repo.ingest_file_with_telemetry(log_file, source_id="src-test")
    assert run1.status == "partial"  # 2 accepted, 1 dropped malformed
    assert run1.accepted_count == 2
    assert run1.duplicate_count == 0
    assert run1.malformed_count == 1
    assert run1.error_summary is not None

    # Check source status updated
    src_after = repo.get_source("src-test")
    assert src_after.most_recent_status == "partial"
    assert src_after.last_ingested_at is not None

    # Re-ingest exact same file (idempotent duplicate detection)
    run2 = repo.ingest_file_with_telemetry(log_file, source_id="src-test")
    assert run2.accepted_count == 0
    assert run2.duplicate_count == 2
    assert run2.malformed_count == 1

    runs = repo.list_ingestion_runs(source_id="src-test")
    assert len(runs) == 2


# =============================================================================
# TASK 4: SOC TRIAGE SERVICE & CASE ESCALATION
# =============================================================================

def test_triage_service_case_escalation():
    repo = EventRepository(":memory:")
    svc = SOCTriageService(repo)

    a1 = create_sample_alert("alt-esc-1")
    a2 = create_sample_alert("alt-esc-2")
    repo.save_alert(a1)
    repo.save_alert(a2)

    case = svc.escalate_alerts_to_case(
        alert_ids=["alt-esc-1", "alt-esc-2"],
        title="Escalated Brute Force Investigation",
        summary="Multiple brute force attempts observed against infrastructure",
        severity="high",
        analyst="lead_analyst",
    )

    assert case.title == "Escalated Brute Force Investigation"
    assert case.status == "investigating"
    assert case.assigned_analyst == "lead_analyst"
    assert len(case.alert_ids) == 2

    # Check alert status transitioned to 'investigating'
    loaded_a1 = repo.get_alert_by_id("alt-esc-1")
    assert loaded_a1.status == "investigating"
    hist = repo.get_alert_history("alt-esc-1")
    assert any("Escalated to investigation case" in (h.reason or "") for h in hist)


def test_triage_service_resolve_and_false_positive():
    repo = EventRepository(":memory:")
    svc = SOCTriageService(repo)
    alert = create_sample_alert("alt-res-1")
    repo.save_alert(alert)

    # Must fail without a documented reason
    with pytest.raises(ValueError):
        svc.resolve_alert("alt-res-1", "")

    # Triage first to allow resolution
    svc.triage_alert("alt-res-1", "triaged")

    resolved = svc.resolve_alert("alt-res-1", "User confirmed legitimate password reset")
    assert resolved.status == "resolved"

    fp_alert = create_sample_alert("alt-fp-1")
    repo.save_alert(fp_alert)
    svc.triage_alert("alt-fp-1", "triaged")
    fp = svc.mark_false_positive("alt-fp-1", "Known vulnerability scanner execution")
    assert fp.status == "false_positive"


# =============================================================================
# TASK 5: SAFE RESPONSE PLAYBOOKS
# =============================================================================

def test_playbook_matching_and_simulation():
    registry = PlaybookRegistry()
    playbooks = registry.list_playbooks()
    assert len(playbooks) >= 2

    # Find playbook for AUTH-001
    auth_pbs = registry.find_playbooks_for_rule("AUTH-001")
    assert len(auth_pbs) == 1
    pb = auth_pbs[0]
    assert pb.playbook_id == "PB-AUTH-001"

    alert = create_sample_alert()
    sim_result = simulate_playbook_execution(pb, alert, analyst="soc_analyst", approved=True)

    assert sim_result.playbook_id == "PB-AUTH-001"
    assert sim_result.alert_id == alert.alert_id
    assert sim_result.approved is True
    assert sim_result.status == "simulated"
    assert len(sim_result.simulated_actions) == 5

    # Safety Invariant: Every step is marked as simulated and live execution prevented
    for act in sim_result.simulated_actions:
        assert act["simulated"] is True
        assert act["live_execution_prevented"] is True
        assert "advisory_notes" in act

    # Persist simulation run in repository
    repo = EventRepository(":memory:")
    repo.save_alert(alert)
    repo.record_playbook_run(sim_result)

    recorded_runs = repo.list_playbook_runs(alert_id=alert.alert_id)
    assert len(recorded_runs) == 1
    assert recorded_runs[0].playbook_id == "PB-AUTH-001"

    # Audit history should capture playbook simulation
    hist = repo.get_alert_history(alert.alert_id)
    assert any(h.action == "playbook_simulated" for h in hist)


# =============================================================================
# TASK 7: MIGRATION FROM PREVIOUS SCHEMA (NO DATA LOSS)
# =============================================================================

def test_legacy_database_migration_without_data_loss(tmp_path):
    """Verify that a database created with pre-Milestone 6 schema acquires new columns seamlessly."""
    legacy_db_path = tmp_path / "legacy.db"

    # Manually create pre-M6 schema
    conn = sqlite3.connect(str(legacy_db_path))
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.executescript("""
    CREATE TABLE events (
        event_id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        event_type TEXT NOT NULL,
        action TEXT NOT NULL,
        status TEXT NOT NULL,
        user TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        destination_ip TEXT,
        source_port INTEGER,
        destination_port INTEGER,
        severity TEXT NOT NULL DEFAULT 'low',
        details_json TEXT,
        raw_event_json TEXT,
        ingested_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
    );
    CREATE TABLE alerts (
        alert_id TEXT PRIMARY KEY,
        rule_id TEXT NOT NULL,
        rule_name TEXT NOT NULL,
        title TEXT NOT NULL,
        severity TEXT NOT NULL,
        description TEXT,
        explanation TEXT NOT NULL,
        username TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        triggered_at TEXT NOT NULL,
        observed_time_window_json TEXT NOT NULL,
        configured_thresholds_json TEXT NOT NULL,
        observed_failures_count INTEGER NOT NULL,
        recommended_action TEXT NOT NULL,
        fingerprint TEXT UNIQUE NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
    );
    CREATE TABLE alert_events (
        alert_id TEXT NOT NULL,
        event_id TEXT NOT NULL,
        linked_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
        PRIMARY KEY (alert_id, event_id)
    );
    """)

    # Insert pre-M6 alert
    conn.execute(
        """
        INSERT INTO alerts (
            alert_id, rule_id, rule_name, title, severity, description,
            explanation, username, source_ip, triggered_at, observed_time_window_json,
            configured_thresholds_json, observed_failures_count, recommended_action, fingerprint
        ) VALUES (
            'alt-leg-1', 'AUTH-001', 'Auth Rule', 'Legacy Alert', 'high', 'desc',
            'expl', 'legacy_user', '10.0.0.99', '2026-10-26T09:00:00Z', '{}', '{}', 5, 'rec', 'fp-leg-1'
        );
        """
    )
    conn.commit()
    conn.close()

    # Now open with EventRepository (triggers migrate_schema)
    repo = EventRepository(legacy_db_path)
    loaded = repo.get_alert_by_id("alt-leg-1")

    # Assert legacy record is completely intact
    assert loaded is not None
    assert loaded.alert_id == "alt-leg-1"
    assert loaded.username == "legacy_user"
    # Assert newly migrated columns have safe default values
    assert loaded.status == "new"
    assert loaded.assigned_to is None
    assert loaded.disposition_reason is None

    # Verify that the legacy alert can now undergo new M6 operations without errors
    updated = repo.assign_alert("alt-leg-1", assigned_to="migrated_analyst")
    assert updated.assigned_to == "migrated_analyst"
    assert updated.status == "triaged"

    repo.close()


# =============================================================================
# CLI WORKFLOW INTEGRATION
# =============================================================================

def test_cli_soc_commands(tmp_path):
    test_db = str(tmp_path / "soc_cli.db")

    # 1. Register a source
    cmd_src = [
        sys.executable, "-m", "traceproof.cli", "sources", "register",
        "--id", "src-cli-1", "--name", "Corporate VPN Gateway", "--type", "file",
        "--format", "json", "--db", test_db
    ]
    p_src = subprocess.run(cmd_src, capture_output=True, text=True)
    assert p_src.returncode == 0
    assert "Successfully Registered Telemetry Source" in p_src.stdout

    # 2. Ingest sample and run detection
    cmd_det = [
        sys.executable, "-m", "traceproof.cli", "detect",
        "data/samples/auth_bruteforce_sample.json",
        "--source-id", "src-cli-1",
        "--db", test_db
    ]
    p_det = subprocess.run(cmd_det, capture_output=True, text=True)
    assert p_det.returncode == 0
    assert "New alerts persisted" in p_det.stdout

    # 3. Check sources runs
    cmd_runs = [sys.executable, "-m", "traceproof.cli", "sources", "runs", "--db", test_db]
    p_runs = subprocess.run(cmd_runs, capture_output=True, text=True)
    assert p_runs.returncode == 0
    assert "src-cli-1" in p_runs.stdout

    # 4. Alert summary
    cmd_sum = [sys.executable, "-m", "traceproof.cli", "alert", "summary", "--db", test_db]
    p_sum = subprocess.run(cmd_sum, capture_output=True, text=True)
    assert p_sum.returncode == 0
    assert "Total Stored Alerts" in p_sum.stdout

    # 5. Alert list
    cmd_list = [sys.executable, "-m", "traceproof.cli", "alert", "list", "--db", test_db]
    p_list = subprocess.run(cmd_list, capture_output=True, text=True)
    assert p_list.returncode == 0
    assert "AUTH-001" in p_list.stdout

    # Find the generated alert ID from list
    alert_id = None
    for line in p_list.stdout.splitlines():
        if "alt-" in line:
            alert_id = line.split()[0]
            break
    assert alert_id is not None

    # 6. Alert view
    cmd_view = [sys.executable, "-m", "traceproof.cli", "alert", "view", alert_id, "--db", test_db]
    p_view = subprocess.run(cmd_view, capture_output=True, text=True)
    assert p_view.returncode == 0
    assert "Queue Priority" in p_view.stdout
    assert "Alert Activity and Audit Trail" in p_view.stdout

    # 7. Alert assign
    cmd_assign = [
        sys.executable, "-m", "traceproof.cli", "alert", "assign",
        alert_id, "--analyst", "analyst_carol", "--db", test_db
    ]
    p_assign = subprocess.run(cmd_assign, capture_output=True, text=True)
    assert p_assign.returncode == 0
    assert "analyst_carol" in p_assign.stdout

    # 8. Playbook simulate
    cmd_sim = [
        sys.executable, "-m", "traceproof.cli", "playbook", "simulate",
        "PB-AUTH-001", "--alert-id", alert_id, "--analyst", "analyst_carol",
        "--approve", "--db", test_db
    ]
    p_sim = subprocess.run(cmd_sim, capture_output=True, text=True)
    assert p_sim.returncode == 0
    assert "Safe Response Playbook Simulation Complete" in p_sim.stdout
    assert "Zero production systems were modified" in p_sim.stdout

    # 9. Alert history
    cmd_hist = [sys.executable, "-m", "traceproof.cli", "alert", "history", alert_id, "--db", test_db]
    p_hist = subprocess.run(cmd_hist, capture_output=True, text=True)
    assert p_hist.returncode == 0
    assert "playbook_simulated" in p_hist.stdout
