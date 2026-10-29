"""Integration tests for the Detection Rule Pack and Engine."""

from pathlib import Path
import pytest

from traceproof.detections.engine import DetectionEngine, get_default_rules
from traceproof.parser.event_parser import parse_events_file
from traceproof.storage.repository import EventRepository


def test_rule_metadata_consistency():
    """Verify that every rule in the rule pack adheres to consistent metadata standards."""
    engine = DetectionEngine()
    rules = engine.list_rules()
    assert len(rules) >= 4

    expected_ids = {"AUTH-001", "AUTH-002", "AUTH-003", "PROC-001"}
    actual_ids = {r.rule_id for r in rules}
    assert expected_ids.issubset(actual_ids)

    for rule in rules:
        meta = rule.metadata
        assert meta["rule_id"] == rule.rule_id
        assert len(meta["rule_name"]) > 0
        assert len(meta["description"]) > 0
        assert len(meta["intended_purpose"]) > 0
        assert meta["severity"] in ("low", "medium", "high", "critical")
        assert "technique_id" in meta["mitre_attack"]
        assert "tactic" in meta["mitre_attack"]
        assert len(meta["attack_tactic"]) > 0
        assert len(meta["attack_technique"]) > 0
        assert len(meta["attack_technique_id"]) > 0
        assert len(meta["required_event_ids"]) > 0
        assert len(meta["data_sources"]) > 0
        assert len(meta["fields_read"]) > 0
        assert len(meta["known_limitations"]) > 0
        assert meta["status"] in ("exists", "unit-tested")
        assert len(meta["required_fields"]) > 0
        assert isinstance(meta["thresholds"], dict)


def test_rule_pack_execution_on_all_synthetic_samples():
    """Verify that each synthetic scenario triggers its expected rule cleanly."""
    engine = DetectionEngine()

    # 1. AUTH-001 Sample: 5 failures + 1 success for same user/IP
    auth1_events = parse_events_file("data/samples/auth_bruteforce_sample.json")
    alerts1 = engine.evaluate(auth1_events)
    assert len(alerts1) == 1
    assert alerts1[0].rule_id == "AUTH-001"

    # 2. AUTH-002 Sample: Password Spraying across 6 distinct users
    auth2_events = parse_events_file("data/samples/password_spray_sample.json")
    alerts2 = engine.evaluate(auth2_events)
    assert len(alerts2) == 1
    assert alerts2[0].rule_id == "AUTH-002"

    # 3. AUTH-003 Sample: Distributed attempts against 1 user from 4 distinct IPs
    auth3_events = parse_events_file("data/samples/distributed_auth_sample.json")
    alerts3 = engine.evaluate(auth3_events)
    assert len(alerts3) == 1
    assert alerts3[0].rule_id == "AUTH-003"

    # 4. PROC-001 Sample: Encoded PowerShell process creation
    proc_events = parse_events_file("data/samples/process_execution_sample.json")
    alerts_proc = engine.evaluate(proc_events)
    assert len(alerts_proc) == 1
    assert alerts_proc[0].rule_id == "PROC-001"


def test_rule_filtering_by_id():
    """Verify selecting specific rules via rule_ids."""
    engine = DetectionEngine()
    auth2_events = parse_events_file("data/samples/password_spray_sample.json")

    # Only run AUTH-001 -> should produce 0 alerts on spray sample
    alerts_none = engine.evaluate(auth2_events, rule_ids=["AUTH-001"])
    assert len(alerts_none) == 0

    # Run AUTH-002 -> produces 1 alert
    alerts_target = engine.evaluate(auth2_events, rule_ids=["AUTH-002"])
    assert len(alerts_target) == 1
    assert alerts_target[0].rule_id == "AUTH-002"


def test_engine_idempotent_persistence_across_multiple_rules():
    """Verify that evaluate_and_persist handles multiple rules idempotently."""
    repo = EventRepository(":memory:")
    events = (
        parse_events_file("data/samples/auth_bruteforce_sample.json")
        + parse_events_file("data/samples/password_spray_sample.json")
    )
    repo.ingest_events(events)

    engine = DetectionEngine()

    # First run
    res1 = engine.evaluate_and_persist(repo)
    assert res1.total_alerts_detected == 2
    assert res1.new_alerts_saved == 2
    assert res1.duplicate_alerts_ignored == 0

    # Second run
    res2 = engine.evaluate_and_persist(repo)
    assert res2.total_alerts_detected == 2
    assert res2.new_alerts_saved == 0
    assert res2.duplicate_alerts_ignored == 2

    stored = repo.get_alerts()
    assert len(stored) == 2
    stored_rule_ids = {a.rule_id for a in stored}
    assert stored_rule_ids == {"AUTH-001", "AUTH-002"}

    repo.close()
