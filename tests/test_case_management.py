"""Tests for Case Management (Task 1)."""

from datetime import datetime, timezone
from pathlib import Path
import pytest

from traceproof.models.alert import Alert
from traceproof.models.case import (
    AlertNotFoundError,
    CaseNotFoundError,
    InvalidCaseStatusError,
)
from traceproof.storage.repository import EventRepository


def make_test_alert(alert_id: str, rule_id: str = "AUTH-001") -> Alert:
    """Helper to create a valid Alert instance for case tests."""
    return Alert.create(
        rule_id=rule_id,
        rule_name="Test Rule",
        title=f"Test Alert {alert_id}",
        severity="medium",
        description="Test description",
        explanation="Test explanation",
        username=f"user_{alert_id}",
        source_ip="198.51.100.42",
        triggered_at=datetime(2026, 10, 26, 8, 14, 35, tzinfo=timezone.utc),
        observed_time_window={"duration": 18.0},
        configured_thresholds={"min_failures": 5},
        observed_failures_count=5,
        supporting_event_ids=[f"evt-{alert_id}"],
        recommended_action="Investigate",
    )


def test_create_and_retrieve_case():
    repo = EventRepository(":memory:")
    alert = make_test_alert("alt-001")
    repo.save_alert(alert)

    case = repo.create_case(
        title="Unauthorized Login Spike",
        summary="Multiple failed logins followed by access",
        status="open",
        severity="high",
        assigned_analyst="alice_soc",
        alert_ids=[alert.alert_id],
    )

    assert case.case_id.startswith("case-")
    assert case.title == "Unauthorized Login Spike"
    assert case.status == "open"
    assert case.severity == "high"
    assert case.assigned_analyst == "alice_soc"
    assert case.alert_ids == (alert.alert_id,)

    retrieved = repo.get_case(case.case_id)
    assert retrieved is not None
    assert retrieved.case_id == case.case_id
    assert retrieved.title == case.title
    assert retrieved.alert_ids == (alert.alert_id,)

    repo.close()


def test_case_status_updates():
    repo = EventRepository(":memory:")
    case = repo.create_case(title="Brute force inquiry")

    assert case.status == "open"

    c1 = repo.update_case(case.case_id, status="investigating", summary="Active triage started")
    assert c1.status == "investigating"
    assert c1.summary == "Active triage started"
    assert c1.updated_at >= case.updated_at

    c2 = repo.update_case(case.case_id, status="resolved")
    assert c2.status == "resolved"

    c3 = repo.update_case(case.case_id, status="closed")
    assert c3.status == "closed"

    repo.close()


def test_invalid_case_status_rejected():
    repo = EventRepository(":memory:")
    case = repo.create_case(title="Valid case")

    with pytest.raises(InvalidCaseStatusError):
        repo.update_case(case.case_id, status="archived_invalid")

    with pytest.raises(InvalidCaseStatusError):
        repo.create_case(title="Another", status="pending_invalid")

    repo.close()


def test_empty_case_title_rejected():
    repo = EventRepository(":memory:")
    with pytest.raises(ValueError):
        repo.create_case(title="")

    with pytest.raises(ValueError):
        repo.create_case(title="   ")

    repo.close()


def test_nonexistent_case_raises_error():
    repo = EventRepository(":memory:")
    with pytest.raises(CaseNotFoundError):
        repo.update_case("case-nonexistent-999", status="closed")

    with pytest.raises(CaseNotFoundError):
        repo.attach_alert_to_case("case-nonexistent-999", "alt-001")

    with pytest.raises(CaseNotFoundError):
        repo.get_case_alerts("case-nonexistent-999")

    repo.close()


def test_attach_alerts_and_prevent_duplicates():
    repo = EventRepository(":memory:")
    a1 = make_test_alert("alt-1")
    a2 = make_test_alert("alt-2")
    repo.save_alert(a1)
    repo.save_alert(a2)

    case = repo.create_case(title="Multi-alert investigation", alert_ids=[a1.alert_id])
    assert case.alert_ids == (a1.alert_id,)

    # Attach second alert
    res_a2 = repo.attach_alert_to_case(case.case_id, a2.alert_id)
    assert res_a2 is True

    updated_case = repo.get_case(case.case_id)
    assert set(updated_case.alert_ids) == {a1.alert_id, a2.alert_id}

    # Attach duplicate (a1 again)
    res_dup = repo.attach_alert_to_case(case.case_id, a1.alert_id)
    assert res_dup is False  # Duplicate prevented

    # Verify no duplicates in database
    case_alerts = repo.get_case_alerts(case.case_id)
    assert len(case_alerts) == 2

    repo.close()


def test_attach_nonexistent_alert_rejected():
    repo = EventRepository(":memory:")
    case = repo.create_case(title="Case with valid alert")

    with pytest.raises(AlertNotFoundError):
        repo.attach_alert_to_case(case.case_id, "alt-fake-999")

    with pytest.raises(AlertNotFoundError):
        repo.create_case(title="Case with bad alert", alert_ids=["alt-missing"])

    repo.close()


def test_list_cases_with_status_filtering():
    repo = EventRepository(":memory:")
    c1 = repo.create_case(title="Case 1", status="open")
    c2 = repo.create_case(title="Case 2", status="investigating")
    c3 = repo.create_case(title="Case 3", status="resolved")

    all_cases = repo.list_cases()
    assert len(all_cases) == 3

    open_cases = repo.list_cases(status="open")
    assert len(open_cases) == 1
    assert open_cases[0].case_id == c1.case_id

    inv_cases = repo.list_cases(status="investigating")
    assert len(inv_cases) == 1
    assert inv_cases[0].case_id == c2.case_id

    repo.close()


def test_case_persistence_across_database_reloads(tmp_path: Path):
    db_file = tmp_path / "case_test.db"

    repo1 = EventRepository(db_file)
    alert = make_test_alert("alt-persist")
    repo1.save_alert(alert)

    case = repo1.create_case(
        title="Persistent Case",
        summary="Testing SQLite persistence",
        status="investigating",
        alert_ids=[alert.alert_id],
    )
    repo1.close()

    # Reconnect
    repo2 = EventRepository(db_file)
    loaded = repo2.get_case(case.case_id)
    assert loaded is not None
    assert loaded.title == "Persistent Case"
    assert loaded.status == "investigating"
    assert loaded.alert_ids == (alert.alert_id,)

    repo2.close()
