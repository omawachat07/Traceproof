"""Automated test suite for Detection Validation and Quality Evaluation (Milestone 5)."""

from datetime import datetime, timezone
import json
from pathlib import Path
import random
import subprocess
import sys
import pytest

from traceproof.detections.engine import DetectionEngine
from traceproof.validation.metrics import compute_rule_metrics
from traceproof.validation.models import (
    ScenarioResult,
    ValidationReport,
    ValidationScenario,
)
from traceproof.validation.reporting import (
    export_report_file,
    generate_json_report,
    generate_markdown_report,
)
from traceproof.validation.runner import ValidationRunner


@pytest.fixture
def sample_scenario_dict():
    return {
        "scenario_id": "TEST-AUTH1-01",
        "name": "Test Positive Auth Sequence",
        "description": "5 failures followed by 1 success for same user and source IP",
        "target_rule": "AUTH-001",
        "scenario_type": "positive",
        "expected_rule_ids": ["AUTH-001"],
        "events": [
            {
                "event_id": f"ev-{i}",
                "timestamp": f"2026-10-26T10:00:{i*10:02d}Z",
                "event_type": "authentication",
                "action": "login",
                "status": "failure",
                "user": "victim_usr",
                "source_ip": "192.168.1.80",
            }
            for i in range(5)
        ] + [
            {
                "event_id": "ev-success",
                "timestamp": "2026-10-26T10:01:30Z",
                "event_type": "authentication",
                "action": "login",
                "status": "success",
                "user": "victim_usr",
                "source_ip": "192.168.1.80",
            }
        ],
    }


def test_load_scenarios(sample_scenario_dict, tmp_path):
    runner = ValidationRunner()

    # Load from list of dicts
    scenarios = runner.load_scenarios([sample_scenario_dict])
    assert len(scenarios) == 1
    sc = scenarios[0]
    assert sc.scenario_id == "TEST-AUTH1-01"
    assert sc.expected_rule_ids == ["AUTH-001"]

    # Load from JSON file
    file_path = tmp_path / "scenario.json"
    file_path.write_text(json.dumps([sample_scenario_dict]), encoding="utf-8")
    loaded_file = runner.load_scenarios(file_path)
    assert len(loaded_file) == 1
    assert loaded_file[0].scenario_id == "TEST-AUTH1-01"

    # Nonexistent path
    with pytest.raises(FileNotFoundError):
        runner.load_scenarios(tmp_path / "nonexistent.json")


def test_run_scenario_positive(sample_scenario_dict):
    runner = ValidationRunner()
    scenario = ValidationScenario.from_dict(sample_scenario_dict)
    result = runner.run_scenario(scenario)

    assert result.passed is True
    assert result.expected_detections == ["AUTH-001"]
    assert result.missed_detections == []
    assert result.unexpected_alerts == []
    assert result.events_count == 6
    assert result.valid_events_count == 6
    assert result.parsing_errors_count == 0
    assert len(result.alerts) == 1
    assert "Confirmed expected detection" in result.explanation


def test_run_scenario_missed_detection():
    runner = ValidationRunner()
    # Expects AUTH-001, but only provides 3 failures then success (sub-threshold)
    scenario = ValidationScenario(
        scenario_id="MISS-01",
        name="Missed Sequence",
        description="Fails threshold",
        target_rule="AUTH-001",
        scenario_type="positive",
        expected_rule_ids=["AUTH-001"],
        events=[
            {
                "event_id": f"ev-{i}",
                "timestamp": f"2026-10-26T10:00:{i*10:02d}Z",
                "event_type": "authentication",
                "action": "login",
                "status": "failure",
                "user": "test_usr",
                "source_ip": "10.0.0.5",
            }
            for i in range(3)
        ] + [
            {
                "event_id": "ev-s",
                "timestamp": "2026-10-26T10:01:00Z",
                "event_type": "authentication",
                "action": "login",
                "status": "success",
                "user": "test_usr",
                "source_ip": "10.0.0.5",
            }
        ],
    )

    result = runner.run_scenario(scenario)
    assert result.passed is False
    assert result.missed_detections == ["AUTH-001"]
    assert result.expected_detections == []
    assert result.unexpected_alerts == []
    assert "Missed expected detection(s): AUTH-001" in result.explanation


def test_run_scenario_unexpected_alert():
    runner = ValidationRunner()
    # Expects no detections ([]), but supplies suspicious process execution
    scenario = ValidationScenario(
        scenario_id="UNEXP-01",
        name="Unexpected Alert",
        description="Ground truth marked as clean but contains encoded command",
        target_rule="PROC-001",
        scenario_type="negative",
        expected_rule_ids=[],
        events=[
            {
                "event_id": "ev-p",
                "timestamp": "2026-10-26T10:00:00Z",
                "event_type": "process",
                "action": "execute",
                "status": "success",
                "user": "admin",
                "source_ip": "10.0.0.1",
                "details": {
                    "command_line": "powershell.exe -encodedcommand SQBFAFgA...",
                    "process_name": "powershell.exe",
                },
            }
        ],
    )

    result = runner.run_scenario(scenario)
    assert result.passed is False
    assert result.unexpected_alerts == ["PROC-001"]
    assert result.missed_detections == []
    assert "Generated unexpected alert(s): PROC-001" in result.explanation


def test_quality_metrics_calculation():
    # Construct mock ScenarioResults to test precision/recall/F1 formulas
    # 2 True Positives, 1 False Positive, 1 False Negative, 2 True Negatives
    results = [
        ScenarioResult("S1", "N1", "AUTH-001", "positive", ["AUTH-001"], ["AUTH-001"], True, ["AUTH-001"], [], [], "", 1, 1, 0),
        ScenarioResult("S2", "N2", "AUTH-001", "positive", ["AUTH-001"], ["AUTH-001"], True, ["AUTH-001"], [], [], "", 1, 1, 0),
        ScenarioResult("S3", "N3", "AUTH-001", "negative", [], ["AUTH-001"], False, [], [], ["AUTH-001"], "", 1, 1, 0),
        ScenarioResult("S4", "N4", "AUTH-001", "positive", ["AUTH-001"], [], False, [], ["AUTH-001"], [], "", 1, 1, 0),
        ScenarioResult("S5", "N5", "AUTH-001", "negative", [], [], True, [], [], [], "", 1, 1, 0),
        ScenarioResult("S6", "N6", "AUTH-001", "negative", [], [], True, [], [], [], "", 1, 1, 0),
    ]

    metrics = compute_rule_metrics("AUTH-001", "Suspicious Auth Sequence", results)
    assert metrics.true_positives == 2
    assert metrics.false_positives == 1
    assert metrics.false_negatives == 1
    assert metrics.true_negatives == 2

    # Precision = TP / (TP + FP) = 2 / 3 = 0.6667
    assert metrics.precision == pytest.approx(2.0 / 3.0)
    # Recall = TP / (TP + FN) = 2 / 3 = 0.6667
    assert metrics.recall == pytest.approx(2.0 / 3.0)
    # F1 = 2 * (P * R) / (P + R) = 2/3 = 0.6667
    assert metrics.f1_score == pytest.approx(2.0 / 3.0)


def test_quality_metrics_edge_case_zero_division():
    # No positive predictions or expectations
    results = [
        ScenarioResult("S1", "N1", "AUTH-001", "negative", [], [], True, [], [], [], "", 1, 1, 0),
    ]
    metrics = compute_rule_metrics("AUTH-001", "Rule Name", results)
    assert metrics.true_positives == 0
    assert metrics.false_positives == 0
    assert metrics.false_negatives == 0
    assert metrics.true_negatives == 1
    assert metrics.precision is None
    assert metrics.recall is None
    assert metrics.f1_score is None


def test_shuffled_event_order_in_validation(sample_scenario_dict):
    runner = ValidationRunner()
    scenario = ValidationScenario.from_dict(sample_scenario_dict)

    # Reverse event order
    reversed_events = list(reversed(scenario.events))
    shuffled_scenario = ValidationScenario(
        scenario_id="SHUFFLED-01",
        name="Shuffled Scenario",
        description="Events in reverse order",
        target_rule="AUTH-001",
        scenario_type="positive",
        expected_rule_ids=["AUTH-001"],
        events=reversed_events,
    )

    result = runner.run_scenario(shuffled_scenario)
    assert result.passed is True
    assert result.expected_detections == ["AUTH-001"]


def test_malformed_event_handling_in_scenarios():
    runner = ValidationRunner()
    scenario = ValidationScenario(
        scenario_id="MALFORMED-PARSE-01",
        name="Malformed Events",
        description="Invalid fields drop cleanly",
        target_rule="AUTH-001",
        scenario_type="malformed",
        expected_rule_ids=[],
        events=[
            {"event_id": "bad-1", "timestamp": "invalid_date", "event_type": "authentication", "action": "login", "status": "failure", "user": "u", "source_ip": "1.1.1.1"},
            {"event_id": "bad-2", "timestamp": "2026-10-26T10:00:00Z", "event_type": "authentication", "action": "login", "status": "failure", "user": "u", "source_ip": "999.999.999.999"},
            {"event_id": "valid-1", "timestamp": "2026-10-26T10:00:00Z", "event_type": "authentication", "action": "login", "status": "failure", "user": "u", "source_ip": "10.0.0.1"},
        ],
    )

    result = runner.run_scenario(scenario)
    assert result.passed is True
    assert result.events_count == 3
    assert result.valid_events_count == 1
    assert result.parsing_errors_count == 2


def test_full_validation_corpus_passes():
    """Execute the full 32-scenario validation corpus against the real DetectionEngine."""
    corpus_path = Path("data/validation/scenarios.json")
    assert corpus_path.exists(), "scenarios.json must exist"

    runner = ValidationRunner()
    scenarios = runner.load_scenarios(corpus_path)
    assert len(scenarios) == 32

    report = runner.run_suite(scenarios)

    # Assert overall pass
    assert report.overall_passed is True
    assert report.passed_scenarios == 32
    assert report.failed_scenarios == 0
    assert report.benchmark.total_events == 123
    assert report.benchmark.valid_events == 117
    assert report.benchmark.duration_seconds > 0.0
    assert report.benchmark.throughput_events_per_sec > 0.0

    # Assert every registered rule in the 32-scenario baseline suite has 100% precision, recall, and F1
    for rule_id, metrics in report.rule_metrics.items():
        assert metrics.false_positives == 0, f"Rule {rule_id} generated unexpected false positives"
        assert metrics.false_negatives == 0, f"Rule {rule_id} generated false negatives"
        if rule_id in {"AUTH-001", "AUTH-002", "AUTH-003", "PROC-001"}:
            assert metrics.true_positives > 0, f"Rule {rule_id} should have positive test coverage"
            assert metrics.precision == 1.0
            assert metrics.recall == 1.0
            assert metrics.f1_score == 1.0


def test_rule_filtering_in_suite():
    corpus_path = Path("data/validation/scenarios.json")
    runner = ValidationRunner()
    scenarios = runner.load_scenarios(corpus_path)

    report = runner.run_suite(scenarios, rule_filter="AUTH-001")
    assert report.overall_passed is True
    # Only AUTH-001 scenarios should have been evaluated
    assert all(r.target_rule == "AUTH-001" or "AUTH-001" in r.expected_rule_ids for r in report.scenario_results)
    assert "AUTH-001" in report.rule_metrics
    assert len(report.rule_metrics) == 1


def test_report_generation_markdown_and_json():
    corpus_path = Path("data/validation/scenarios.json")
    runner = ValidationRunner()
    scenarios = runner.load_scenarios(corpus_path)
    report = runner.run_suite(scenarios[:3])

    # JSON report
    json_text = generate_json_report(report)
    parsed_json = json.loads(json_text)
    assert parsed_json["report_id"] == report.report_id
    assert "rule_metrics" in parsed_json
    assert "scenario_results" in parsed_json
    assert "benchmark" in parsed_json

    # Markdown report
    md_text = generate_markdown_report(report)
    assert "# TraceProof Detection Validation Report" in md_text
    assert "## Execution Benchmark & Host Environment" in md_text
    assert "## Detection Quality Metrics" in md_text
    assert "## Scenario Evaluation Results" in md_text
    assert report.report_id in md_text


def test_export_report_file_and_overwrite(tmp_path):
    report_content = "# Test Validation Report"
    target_file = tmp_path / "report.md"

    # Initial export
    exported = export_report_file(report_content, target_file)
    assert exported.exists()
    assert exported.read_text(encoding="utf-8") == report_content

    # Export again without overwrite should raise FileExistsError
    with pytest.raises(FileExistsError):
        export_report_file("new content", target_file, overwrite=False)

    # Export with overwrite should succeed
    export_report_file("new content", target_file, overwrite=True)
    assert target_file.read_text(encoding="utf-8") == "new content"


def test_cli_validate_execution():
    cmd = [sys.executable, "-m", "traceproof.cli", "validate"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0
    assert "TraceProof Detection Validation & Quality Evaluation Suite" in proc.stdout
    assert "[PASS] (32/32 scenarios passed)" in proc.stdout
    assert "AUTH-001" in proc.stdout
    assert "AUTH-002" in proc.stdout
    assert "AUTH-003" in proc.stdout
    assert "PROC-001" in proc.stdout


def test_cli_validate_export_reports(tmp_path):
    json_path = tmp_path / "cli_val.json"
    md_path = tmp_path / "cli_val.md"

    cmd = [
        sys.executable,
        "-m",
        "traceproof.cli",
        "validate",
        "--export-json",
        str(json_path),
        "--export-markdown",
        str(md_path),
        "--rule",
        "AUTH-002",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0
    assert json_path.exists()
    assert md_path.exists()
    assert "Exported JSON validation report" in proc.stdout
    assert "Exported Markdown validation report" in proc.stdout


def test_cli_validate_failure_exit_code(tmp_path):
    # Create scenario with intentionally mismatched expectation
    bad_scenario = [
        {
            "scenario_id": "BAD-EXP-01",
            "name": "Bad Expectation Scenario",
            "description": "Claims AUTH-001 is expected on empty events",
            "target_rule": "AUTH-001",
            "scenario_type": "positive",
            "expected_rule_ids": ["AUTH-001"],
            "events": [],
        }
    ]
    bad_file = tmp_path / "bad_corpus.json"
    bad_file.write_text(json.dumps(bad_scenario), encoding="utf-8")

    cmd = [
        sys.executable,
        "-m",
        "traceproof.cli",
        "validate",
        "--corpus",
        str(bad_file),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 1
    assert "[FAIL] (0/1 scenarios passed)" in proc.stdout
    assert "Validation Mismatches Detected" in proc.stdout
