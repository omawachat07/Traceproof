"""Tests for Evidence-Linked Timeline Service (Task 2)."""

from datetime import datetime, timedelta, timezone
import pytest

from traceproof.investigation.timeline import TimelineService
from traceproof.models.alert import Alert
from traceproof.models.case import CaseNotFoundError
from traceproof.models.event import SecurityEvent
from traceproof.storage.repository import EventRepository


def make_event(event_id: str, ts: datetime, status: str = "failure", user: str = "alice") -> SecurityEvent:
    return SecurityEvent(
        event_id=event_id,
        timestamp=ts,
        event_type="authentication",
        action="login",
        status=status,
        user=user,
        source_ip="198.51.100.42",
        destination_ip="10.0.1.15",
        severity="low",
        details={"attempt": event_id},
    )


def test_timeline_chronological_ordering_and_tie_breaking():
    repo = EventRepository(":memory:")
    base = datetime(2026, 10, 26, 9, 0, 0, tzinfo=timezone.utc)

    # ev1, ev2 have the same timestamp -> tie-breaker by event_id ascending
    ev1 = make_event("evt-b", base)
    ev2 = make_event("evt-a", base)
    ev3 = make_event("evt-c", base + timedelta(seconds=10))

    repo.ingest_events([ev1, ev2, ev3])

    alert = Alert.create(
        rule_id="AUTH-001",
        rule_name="Test Rule",
        title="Alert 1",
        severity="medium",
        description="desc",
        explanation="exp",
        username="alice",
        source_ip="198.51.100.42",
        triggered_at=base + timedelta(seconds=10),
        observed_time_window={},
        configured_thresholds={},
        observed_failures_count=2,
        supporting_event_ids=["evt-b", "evt-a", "evt-c"],
        recommended_action="action",
    )
    repo.save_alert(alert)
    case = repo.create_case(title="Timeline Test Case", alert_ids=[alert.alert_id])

    service = TimelineService(repo)
    timeline = service.build_case_timeline(case.case_id)

    assert timeline.total_events == 3
    assert timeline.total_alerts == 1
    # Check deterministic tie-breaker on identical timestamps: evt-a before evt-b
    assert [e.event_id for e in timeline.events] == ["evt-a", "evt-b", "evt-c"]
    assert timeline.start_time == base
    assert timeline.end_time == base + timedelta(seconds=10)

    repo.close()


def test_timeline_multiple_alerts_sharing_source_event():
    """Verify that when multiple alerts share a source event, it is not duplicated in the timeline."""
    repo = EventRepository(":memory:")
    base = datetime(2026, 10, 26, 9, 0, 0, tzinfo=timezone.utc)

    # Shared event evt-shared, plus distinct events
    ev_shared = make_event("evt-shared", base + timedelta(seconds=5))
    ev1 = make_event("evt-1", base)
    ev2 = make_event("evt-2", base + timedelta(seconds=15))

    repo.ingest_events([ev1, ev_shared, ev2])

    alert1 = Alert.create(
        rule_id="RULE-A",
        rule_name="Rule A",
        title="Alert A",
        severity="low",
        description="desc",
        explanation="exp",
        username="alice",
        source_ip="198.51.100.42",
        triggered_at=base + timedelta(seconds=10),
        observed_time_window={},
        configured_thresholds={},
        observed_failures_count=2,
        supporting_event_ids=["evt-1", "evt-shared"],
        recommended_action="action",
    )

    alert2 = Alert.create(
        rule_id="RULE-B",
        rule_name="Rule B",
        title="Alert B",
        severity="high",
        description="desc",
        explanation="exp",
        username="alice",
        source_ip="198.51.100.42",
        triggered_at=base + timedelta(seconds=20),
        observed_time_window={},
        configured_thresholds={},
        observed_failures_count=2,
        supporting_event_ids=["evt-shared", "evt-2"],
        recommended_action="action",
    )

    repo.save_alert(alert1)
    repo.save_alert(alert2)

    case = repo.create_case(
        title="Cross-Alert Correlation Case",
        alert_ids=[alert1.alert_id, alert2.alert_id],
    )

    service = TimelineService(repo)
    timeline = service.build_case_timeline(case.case_id)

    # 3 unique events total (evt-shared appears only once!)
    assert timeline.total_events == 3
    assert timeline.total_alerts == 2

    # Verify event order and related alerts
    shared_timeline_entry = next(e for e in timeline.events if e.event_id == "evt-shared")
    assert set(shared_timeline_entry.related_alert_ids) == {alert1.alert_id, alert2.alert_id}

    e1_entry = next(e for e in timeline.events if e.event_id == "evt-1")
    assert e1_entry.related_alert_ids == (alert1.alert_id,)

    e2_entry = next(e for e in timeline.events if e.event_id == "evt-2")
    assert e2_entry.related_alert_ids == (alert2.alert_id,)

    repo.close()


def test_timeline_empty_case_and_nonexistent_case():
    repo = EventRepository(":memory:")
    case = repo.create_case(title="Empty Case")

    service = TimelineService(repo)
    empty_timeline = service.build_case_timeline(case.case_id)
    assert empty_timeline.total_events == 0
    assert empty_timeline.total_alerts == 0
    assert empty_timeline.events == ()

    with pytest.raises(CaseNotFoundError):
        service.build_case_timeline("case-missing-123")

    repo.close()
