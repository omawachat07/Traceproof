"""Integration tests for DetectionEngine, storage persistence, and alert relationships."""

from pathlib import Path
import pytest

from traceproof.detections.auth_sequence import SuspiciousAuthSequenceRule
from traceproof.detections.engine import DetectionEngine
from traceproof.parser.event_parser import parse_events_file
from traceproof.storage.repository import EventRepository


def test_detection_engine_with_sample_dataset():
    """Verify that running the detection engine on the sample dataset generates the expected alert."""
    sample_path = Path("data/samples/auth_bruteforce_sample.json")
    events = parse_events_file(sample_path)
    assert len(events) == 6

    repo = EventRepository(":memory:")
    ingest_res = repo.ingest_events(events)
    assert ingest_res.inserted == 6

    engine = DetectionEngine()
    exec_res = engine.evaluate_and_persist(repo)

    assert exec_res.total_alerts_detected == 1
    assert exec_res.new_alerts_saved == 1
    assert exec_res.duplicate_alerts_ignored == 0

    alert = exec_res.alerts[0]
    assert alert.rule_id == "AUTH-001"
    assert alert.username == "secops_admin"
    assert alert.source_ip == "198.51.100.42"
    assert alert.observed_failures_count == 5
    assert len(alert.supporting_event_ids) == 6
    assert alert.supporting_event_ids[-1] == "evt-auth-20261026-006"

    repo.close()


def test_repeated_rule_execution_deduplication():
    """Verify repeated rule execution produces no duplicate alerts in SQLite (Scenario 9)."""
    sample_path = Path("data/samples/auth_bruteforce_sample.json")
    events = parse_events_file(sample_path)

    repo = EventRepository(":memory:")
    repo.ingest_events(events)

    engine = DetectionEngine()

    # First execution: 1 new alert saved
    res_1 = engine.evaluate_and_persist(repo)
    assert res_1.new_alerts_saved == 1
    assert res_1.duplicate_alerts_ignored == 0

    # Second execution on identical state: alert deduplicated via fingerprint
    res_2 = engine.evaluate_and_persist(repo)
    assert res_2.total_alerts_detected == 1
    assert res_2.new_alerts_saved == 0
    assert res_2.duplicate_alerts_ignored == 1

    # Verify total alerts count in database is still exactly 1
    stored_alerts = repo.get_alerts()
    assert len(stored_alerts) == 1
    assert stored_alerts[0].fingerprint == res_1.alerts[0].fingerprint

    repo.close()


def test_alert_to_event_relationship_integrity():
    """Verify that every supporting event ID resolves correctly to stored SecurityEvents (Scenario 10)."""
    sample_path = Path("data/samples/auth_bruteforce_sample.json")
    events = parse_events_file(sample_path)

    repo = EventRepository(":memory:")
    repo.ingest_events(events)

    engine = DetectionEngine()
    exec_res = engine.evaluate_and_persist(repo)
    alert = exec_res.alerts[0]

    # Retrieve all supporting events for this alert from the database
    supporting_events = repo.get_alert_supporting_events(alert.alert_id)
    assert len(supporting_events) == 6

    # Verify ID match and chronological ordering
    resolved_ids = [e.event_id for e in supporting_events]
    assert tuple(resolved_ids) == alert.supporting_event_ids

    # Verify last supporting event is the successful login
    assert supporting_events[-1].status == "success"
    assert supporting_events[-1].event_id == "evt-auth-20261026-006"

    # Verify preceding 5 are failures
    for e in supporting_events[:-1]:
        assert e.status == "failure"
        assert e.user == "secops_admin"
        assert e.source_ip == "198.51.100.42"

    repo.close()


def test_file_backed_database_workflow(tmp_path: Path):
    """Verify that the end-to-end ingestion and alert persistence works seamlessly with file-backed DB."""
    db_file = tmp_path / "traceproof_prod.db"
    sample_path = Path("data/samples/auth_bruteforce_sample.json")
    events = parse_events_file(sample_path)

    # Initial session
    repo1 = EventRepository(db_file)
    repo1.ingest_events(events)
    engine = DetectionEngine()
    engine.evaluate_and_persist(repo1)
    repo1.close()

    # Reopen database in a new connection
    repo2 = EventRepository(db_file)
    stored_events = repo2.get_events()
    stored_alerts = repo2.get_alerts()

    assert len(stored_events) == 6
    assert len(stored_alerts) == 1
    alert = stored_alerts[0]
    assert alert.rule_id == "AUTH-001"

    supporting = repo2.get_alert_supporting_events(alert.alert_id)
    assert len(supporting) == 6

    repo2.close()
