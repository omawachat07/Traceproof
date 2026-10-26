"""Tests for Incident Report Generation and Export (Task 4)."""

import json
from pathlib import Path
import pytest

from traceproof.detections.engine import DetectionEngine
from traceproof.investigation.reporting import IncidentReportGenerator, sanitize_markdown
from traceproof.models.case import CaseNotFoundError
from traceproof.parser.event_parser import parse_events_file
from traceproof.storage.repository import EventRepository


def setup_test_case_with_sample_data(repo: EventRepository) -> str:
    """Helper to ingest sample data, run detection, and create a case with notes."""
    sample_path = Path("data/samples/auth_bruteforce_sample.json")
    events = parse_events_file(sample_path)
    repo.ingest_events(events)

    engine = DetectionEngine()
    exec_res = engine.evaluate_and_persist(repo)
    alert = exec_res.alerts[0]

    case = repo.create_case(
        title="Suspicious SSH Authentication Sequence",
        summary="Automated detection fired on multiple failed SSH attempts followed by successful login.",
        status="investigating",
        severity="medium",
        assigned_analyst="secops_alice",
        alert_ids=[alert.alert_id],
    )

    repo.add_case_note(
        case.case_id,
        content="IP 198.51.100.42 belongs to a cloud VPS provider. Reached out to user to confirm activity.",
        analyst="secops_alice",
    )

    return case.case_id


def test_json_report_generation():
    repo = EventRepository(":memory:")
    case_id = setup_test_case_with_sample_data(repo)

    generator = IncidentReportGenerator(repo)
    report_data = generator.generate_json_report(case_id)

    # Validate schema
    assert report_data["report_version"] == "1.0"
    assert "generated_at" in report_data
    assert report_data["case"]["case_id"] == case_id
    assert report_data["case"]["status"] == "investigating"
    assert len(report_data["alerts_summary"]) == 1
    assert report_data["alerts_summary"][0]["rule_id"] == "AUTH-001"
    assert report_data["timeline"]["total_events"] == 6
    assert len(report_data["analyst_notes"]) == 1

    # Verify analytical assessment disclaimer exists and does NOT claim compromise
    assessment = report_data["analytical_assessment"]
    assert "does NOT definitively prove account compromise" in assessment["disclaimer"]
    assert len(assessment["recommended_actions"]) >= 2
    assert len(assessment["known_limitations"]) >= 1

    # Verify it can be cleanly round-tripped through json.loads(json.dumps)
    serialized = json.dumps(report_data)
    round_tripped = json.loads(serialized)
    assert round_tripped["case"]["case_id"] == case_id

    repo.close()


def test_markdown_report_generation():
    repo = EventRepository(":memory:")
    case_id = setup_test_case_with_sample_data(repo)

    generator = IncidentReportGenerator(repo)
    md = generator.generate_markdown_report(case_id)

    # Validate core sections
    assert "# TraceProof Incident Investigation Report" in md
    assert "## 1. Case Overview" in md
    assert "## 2. Attached Alerts Summary" in md
    assert "## 3. Evidence-Linked Chronological Timeline" in md
    assert "## 4. Analyst Investigation Notes" in md
    assert "## 5. Analytical Assessment & Investigative Guidance" in md

    # Validate specific content
    assert "AUTH-001" in md
    assert "secops_admin" in md
    assert "198.51.100.42" in md
    assert "evt-auth-20261026-001" in md
    assert "evt-auth-20261026-006" in md
    assert "does **not** definitively prove that the account was compromised" in md

    repo.close()


def test_sanitize_markdown_untrusted_log_values():
    """Verify that pipes and newlines in arbitrary log fields do not break Markdown tables."""
    malicious_input = "bad_user|injection|--|test\nnewline_val"
    sanitized = sanitize_markdown(malicious_input)

    assert "\\|" in sanitized
    assert "\n" not in sanitized
    assert "bad_user\\|injection\\|--\\|test newline_val" == sanitized


def test_export_report_file_and_overwrite_protection(tmp_path: Path):
    repo = EventRepository(":memory:")
    case_id = setup_test_case_with_sample_data(repo)
    generator = IncidentReportGenerator(repo)

    report_file = tmp_path / "reports" / "incident_report.md"

    # 1. Initial export
    exported_path = generator.export_report(case_id, report_file, report_format="markdown")
    assert exported_path.exists()
    content = exported_path.read_text(encoding="utf-8")
    assert "# TraceProof Incident Investigation Report" in content

    # 2. Export again without overwrite -> raises FileExistsError
    with pytest.raises(FileExistsError):
        generator.export_report(case_id, report_file, report_format="markdown", overwrite=False)

    # 3. Export again with overwrite=True -> succeeds
    overwritten_path = generator.export_report(case_id, report_file, report_format="markdown", overwrite=True)
    assert overwritten_path.exists()

    # 4. JSON export
    json_file = tmp_path / "reports" / "incident_report.json"
    generator.export_report(case_id, json_file, report_format="json")
    assert json_file.exists()
    json_data = json.loads(json_file.read_text(encoding="utf-8"))
    assert json_data["case"]["case_id"] == case_id

    repo.close()


def test_report_generation_for_nonexistent_case():
    repo = EventRepository(":memory:")
    generator = IncidentReportGenerator(repo)

    with pytest.raises(CaseNotFoundError):
        generator.generate_markdown_report("case-missing-999")

    with pytest.raises(CaseNotFoundError):
        generator.generate_json_report("case-missing-999")

    repo.close()
