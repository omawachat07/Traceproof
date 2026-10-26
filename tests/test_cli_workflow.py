"""End-to-end tests for CLI commands and analyst investigation workflows (Task 5)."""

import json
from pathlib import Path
import pytest

from traceproof.cli import main
from traceproof.storage.repository import EventRepository


def test_cli_full_investigation_lifecycle(tmp_path: Path, monkeypatch, capsys):
    db_path = str(tmp_path / "cli_investigation.db")
    sample_file = "data/samples/auth_bruteforce_sample.json"
    report_file = str(tmp_path / "final_report.md")

    # 1. Detect & Ingest events
    monkeypatch.setattr("sys.argv", ["traceproof", "detect", sample_file, "--db", db_path])
    main()
    out = capsys.readouterr().out
    assert "New events saved: 6" in out
    assert "New alerts persisted   : 1" in out

    # 2. List Alerts via CLI
    monkeypatch.setattr("sys.argv", ["traceproof", "alert", "list", "--db", db_path, "--json"])
    main()
    alert_out = capsys.readouterr().out
    alerts_data = json.loads(alert_out)
    assert len(alerts_data) == 1
    alert_id = alerts_data[0]["alert_id"]

    # 3. Create Case attached to Alert
    monkeypatch.setattr(
        "sys.argv",
        [
            "traceproof",
            "case",
            "create",
            "--title",
            "Investigate Credential Attack",
            "--summary",
            "Initial triage of brute-force alert",
            "--alert-id",
            alert_id,
            "--analyst",
            "soc_bob",
            "--db",
            db_path,
            "--json",
        ],
    )
    main()
    case_out = capsys.readouterr().out
    case_data = json.loads(case_out)
    case_id = case_data["case_id"]
    assert case_data["title"] == "Investigate Credential Attack"
    assert case_data["alert_ids"] == [alert_id]

    # 4. List Cases
    monkeypatch.setattr("sys.argv", ["traceproof", "case", "list", "--db", db_path])
    main()
    list_out = capsys.readouterr().out
    assert case_id in list_out
    assert "OPEN" in list_out

    # 5. Add Investigation Note
    monkeypatch.setattr(
        "sys.argv",
        [
            "traceproof",
            "case",
            "add-note",
            case_id,
            "Validated IP with threat intel feed; IP tagged as scanner.",
            "--analyst",
            "soc_bob",
            "--db",
            db_path,
        ],
    )
    main()
    note_out = capsys.readouterr().out
    assert "Note added to case" in note_out

    # 6. List Notes
    monkeypatch.setattr("sys.argv", ["traceproof", "case", "list-notes", case_id, "--db", db_path])
    main()
    notes_list_out = capsys.readouterr().out
    assert "threat intel feed" in notes_list_out

    # 7. Update Case Status
    monkeypatch.setattr(
        "sys.argv",
        [
            "traceproof",
            "case",
            "update",
            case_id,
            "--status",
            "investigating",
            "--summary",
            "Threat confirmed active; monitoring user session.",
            "--db",
            db_path,
        ],
    )
    main()
    update_out = capsys.readouterr().out
    assert "INVESTIGATING" in update_out

    # 8. View Case Timeline
    monkeypatch.setattr("sys.argv", ["traceproof", "case", "timeline", case_id, "--db", db_path])
    main()
    timeline_out = capsys.readouterr().out
    assert "Total Evidence Events: 6" in timeline_out
    assert "evt-auth-20261026-001" in timeline_out
    assert "evt-auth-20261026-006" in timeline_out

    # 9. View Case Detail
    monkeypatch.setattr("sys.argv", ["traceproof", "case", "view", case_id, "--db", db_path])
    main()
    view_out = capsys.readouterr().out
    assert f"CASE {case_id}" in view_out
    assert "Attached Alerts  : 1" in view_out
    assert "Analyst Notes    : 1" in view_out

    # 10. Export Report
    monkeypatch.setattr(
        "sys.argv",
        [
            "traceproof",
            "case",
            "report",
            case_id,
            "--output",
            report_file,
            "--format",
            "markdown",
            "--db",
            db_path,
        ],
    )
    main()
    report_out = capsys.readouterr().out
    assert "Successfully exported MARKDOWN incident report" in report_out
    assert Path(report_file).exists()

    report_content = Path(report_file).read_text(encoding="utf-8")
    assert f"**Case ID**: `{case_id}`" in report_content
    assert "## 3. Evidence-Linked Chronological Timeline" in report_content
