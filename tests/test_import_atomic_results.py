"""Unit tests for scripts/import_atomic_results.py using synthetic fixtures."""

import json
from pathlib import Path
import tempfile
import pytest

from scripts.import_atomic_results import (
    evaluate_atomic_runs,
    generate_atomic_results_markdown,
    load_log_file,
    validate_manifest,
)


def test_manifest_validation_missing_file():
    missing_path = Path("non_existent_manifest_12345.json")
    valid, errors, data = validate_manifest(missing_path)
    assert not valid
    assert any("does not exist" in e for e in errors)


def test_manifest_validation_incomplete_and_placeholders(tmp_path):
    incomplete_manifest = {
        "operator": "INITIALS_OR_NAME",
        "vm_os_version": "",
        "windows_build": "10.0.22631",
        "atomic_red_team_version": "v3.0.0 (or git tag / module version)",
        "audit_policy_settings": {},
        "runs": None,
    }
    m_path = tmp_path / "bad_manifest.json"
    m_path.write_text(json.dumps(incomplete_manifest), encoding="utf-8")

    valid, errors, data = validate_manifest(m_path)
    assert not valid
    assert len(errors) >= 4
    assert any("'operator' contains unmodified template placeholder" in e for e in errors)
    assert any("'vm_os_version' is missing or empty" in e for e in errors)
    assert any("'audit_policy_settings' is missing or empty" in e for e in errors)
    assert any("'runs' array is missing" in e for e in errors)


def test_manifest_validation_valid(tmp_path):
    good_manifest = {
        "operator": "JD",
        "vm_os_version": "Windows 11 Enterprise 23H2",
        "windows_build": "10.0.22631.3007",
        "atomic_red_team_version": "v3.0.0",
        "audit_policy_settings": {"Account Management": "Success"},
        "runs": [],
    }
    m_path = tmp_path / "good_manifest.json"
    m_path.write_text(json.dumps(good_manifest), encoding="utf-8")

    valid, errors, data = validate_manifest(m_path)
    assert valid
    assert len(errors) == 0
    assert data["operator"] == "JD"


def test_evaluate_synthetic_json_log(tmp_path):
    log_dir = tmp_path / "logs"
    log_dir.mkdir()

    # Create synthetic raw Windows JSON event for Event 4720 (User Account Created)
    synthetic_event = [
        {
            "EventID": 4720,
            "EventRecordID": 1001,
            "TimeCreated": "2026-11-02T14:00:00Z",
            "Computer": "SANDBOX-VM",
            "Channel": "Security",
            "EventData": {
                "TargetUserName": "TraceProofAuditUser",
                "SubjectUserName": "Administrator",
                "TargetSid": "S-1-5-21-123456789-500",
            },
        }
    ]
    export_filename = "atomic_T1136.001-1_2026-11-02T14-00.json"
    (log_dir / export_filename).write_text(json.dumps(synthetic_event), encoding="utf-8")

    manifest = {
        "operator": "JD",
        "vm_os_version": "Windows 11 Enterprise 23H2",
        "windows_build": "22631.3007",
        "atomic_red_team_version": "v3.0.0",
        "audit_policy_settings": {"User Account Management": "Success"},
        "runs": [
            {
                "atomic_test_id": "T1136.001-1",
                "rule_id": "USER-001",
                "export_file": export_filename,
                "execution_status": "COMPLETED",
            }
        ],
    }

    results = evaluate_atomic_runs(manifest, log_dir)
    assert len(results) == 12

    # Check USER-001 results
    user_res = next(r for r in results if r["rule_id"] == "USER-001")
    assert user_res["actually_fired"] == "YES"
    assert "1001" in user_res["triggering_event_record_ids"]
    assert user_res["status"] == "VALIDATED"

    # Other unrun rules should remain PENDING
    other_res = [r for r in results if r["rule_id"] != "USER-001"]
    assert all(r["actually_fired"] == "PENDING" for r in other_res)


def test_evaluate_synthetic_xml_log(tmp_path):
    log_dir = tmp_path / "logs"
    log_dir.mkdir()

    # Synthetic XML for Event 7045 (Service Installed)
    synthetic_xml = """<Events xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <Event>
        <System>
          <EventID>7045</EventID>
          <EventRecordID>2002</EventRecordID>
          <TimeCreated SystemTime="2026-11-02T14:05:00.000000Z" />
          <Computer>SANDBOX-VM</Computer>
          <Channel>System</Channel>
        </System>
        <EventData>
          <Data Name="ServiceName">TraceProofTestSvc</Data>
          <Data Name="ImagePath">C:\\Windows\\Temp\\test_service.exe</Data>
          <Data Name="ServiceType">user mode service</Data>
          <Data Name="StartType">demand start</Data>
        </EventData>
      </Event>
    </Events>"""
    export_filename = "atomic_T1543.003-1_2026-11-02T14-05.xml"
    (log_dir / export_filename).write_text(synthetic_xml, encoding="utf-8")

    manifest = {
        "operator": "JD",
        "vm_os_version": "Windows 11 Enterprise 23H2",
        "windows_build": "22631.3007",
        "atomic_red_team_version": "v3.0.0",
        "audit_policy_settings": {"System": "Success"},
        "runs": [
            {
                "atomic_test_id": "T1543.003-1",
                "rule_id": "SVC-001",
                "export_file": export_filename,
            }
        ],
    }

    results = evaluate_atomic_runs(manifest, log_dir)
    svc_res = next(r for r in results if r["rule_id"] == "SVC-001")
    assert svc_res["actually_fired"] == "YES"
    assert "2002" in svc_res["triggering_event_record_ids"]

    # Verify markdown report formatting
    md = generate_atomic_results_markdown(manifest, results)
    assert "| Rule ID | Atomic Test | Expected Fire | Actually Fired | Triggering EventRecordIDs | Notes |" in md
    assert "| `SVC-001` | `T1543.003-1` | YES | **YES** | 2002 |" in md
    assert "**Rules Validated (Empirical VM Log Evidence)**: 1/12" in md
