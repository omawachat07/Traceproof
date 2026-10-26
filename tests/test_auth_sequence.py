"""Automated tests for Detection Rule AUTH-001 (Suspicious Authentication Sequence)."""

from datetime import datetime, timedelta, timezone
import random
from typing import List, Optional

import pytest

from traceproof.detections.auth_sequence import SuspiciousAuthSequenceRule
from traceproof.models.event import SecurityEvent


def make_event(
    event_id: str,
    timestamp: datetime,
    status: str = "failure",
    user: str = "secops_admin",
    source_ip: str = "198.51.100.42",
    event_type: str = "authentication",
    action: str = "login",
) -> SecurityEvent:
    """Helper to synthesize valid normalized SecurityEvent instances."""
    return SecurityEvent(
        event_id=event_id,
        timestamp=timestamp,
        event_type=event_type,
        action=action,
        status=status,
        user=user,
        source_ip=source_ip,
        destination_ip="10.0.1.15",
        source_port=54000,
        destination_port=22,
        severity="low",
    )


# 1. Five failed logins followed by a matching successful login within thresholds
def test_five_failures_then_success_triggers_alert():
    rule = SuspiciousAuthSequenceRule()
    base_time = datetime(2026, 10, 26, 8, 0, 0, tzinfo=timezone.utc)

    events: List[SecurityEvent] = []
    # 5 failures over 20 seconds
    for i in range(5):
        events.append(
            make_event(
                event_id=f"evt-fail-{i+1}",
                timestamp=base_time + timedelta(seconds=i * 5),
                status="failure",
            )
        )
    # Success 10 seconds after last failure
    events.append(
        make_event(
            event_id="evt-success-1",
            timestamp=base_time + timedelta(seconds=30),
            status="success",
        )
    )

    alerts = rule.evaluate(events)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_id == "AUTH-001"
    assert alert.username == "secops_admin"
    assert alert.source_ip == "198.51.100.42"
    assert alert.observed_failures_count == 5
    assert len(alert.supporting_event_ids) == 6
    assert alert.supporting_event_ids[-1] == "evt-success-1"
    assert "Observed 5 failed authentication attempts" in alert.explanation
    assert alert.severity == "medium"


# 2. Only four failures followed by success: no alert
def test_four_failures_then_success_produces_no_alert():
    rule = SuspiciousAuthSequenceRule()
    base_time = datetime(2026, 10, 26, 8, 0, 0, tzinfo=timezone.utc)

    events = [
        make_event(f"evt-fail-{i+1}", base_time + timedelta(seconds=i * 5), "failure")
        for i in range(4)
    ]
    events.append(make_event("evt-succ", base_time + timedelta(seconds=25), "success"))

    alerts = rule.evaluate(events)
    assert len(alerts) == 0


# 3. Five failures without subsequent success: no alert
def test_five_failures_without_success_produces_no_alert():
    rule = SuspiciousAuthSequenceRule()
    base_time = datetime(2026, 10, 26, 8, 0, 0, tzinfo=timezone.utc)

    events = [
        make_event(f"evt-fail-{i+1}", base_time + timedelta(seconds=i * 5), "failure")
        for i in range(5)
    ]

    alerts = rule.evaluate(events)
    assert len(alerts) == 0


# 4. Successful login for a different user: no alert
def test_success_different_user_produces_no_alert():
    rule = SuspiciousAuthSequenceRule()
    base_time = datetime(2026, 10, 26, 8, 0, 0, tzinfo=timezone.utc)

    events = [
        make_event(
            f"evt-fail-{i+1}",
            base_time + timedelta(seconds=i * 5),
            status="failure",
            user="target_user",
        )
        for i in range(5)
    ]
    events.append(
        make_event(
            "evt-succ",
            base_time + timedelta(seconds=30),
            status="success",
            user="different_user",
        )
    )

    alerts = rule.evaluate(events)
    assert len(alerts) == 0


# 5. Successful login from a different source IP: no alert
def test_success_different_source_ip_produces_no_alert():
    rule = SuspiciousAuthSequenceRule()
    base_time = datetime(2026, 10, 26, 8, 0, 0, tzinfo=timezone.utc)

    events = [
        make_event(
            f"evt-fail-{i+1}",
            base_time + timedelta(seconds=i * 5),
            status="failure",
            source_ip="198.51.100.42",
        )
        for i in range(5)
    ]
    events.append(
        make_event(
            "evt-succ",
            base_time + timedelta(seconds=30),
            status="success",
            source_ip="203.0.113.99",
        )
    )

    alerts = rule.evaluate(events)
    assert len(alerts) == 0


# 6. Failures outside the configured time window: no alert
def test_failures_outside_time_window_produces_no_alert():
    rule = SuspiciousAuthSequenceRule(failure_window_seconds=60.0)
    base_time = datetime(2026, 10, 26, 8, 0, 0, tzinfo=timezone.utc)

    # 5 failures spanning 65 seconds (0s, 15s, 30s, 45s, 65s)
    offsets = [0, 15, 30, 45, 65]
    events = [
        make_event(f"evt-fail-{i+1}", base_time + timedelta(seconds=off), "failure")
        for i, off in enumerate(offsets)
    ]
    events.append(make_event("evt-succ", base_time + timedelta(seconds=70), "success"))

    alerts = rule.evaluate(events)
    assert len(alerts) == 0


# 7. Events supplied in reverse or shuffled order
def test_events_shuffled_and_reversed_order():
    rule = SuspiciousAuthSequenceRule()
    base_time = datetime(2026, 10, 26, 8, 0, 0, tzinfo=timezone.utc)

    events = [
        make_event(f"evt-fail-{i+1}", base_time + timedelta(seconds=i * 5), "failure")
        for i in range(5)
    ]
    events.append(make_event("evt-succ", base_time + timedelta(seconds=30), "success"))

    # Test reverse order
    reversed_events = list(reversed(events))
    alerts_reversed = rule.evaluate(reversed_events)
    assert len(alerts_reversed) == 1
    assert alerts_reversed[0].supporting_event_ids[-1] == "evt-succ"

    # Test shuffled order
    shuffled_events = list(events)
    random.seed(42)
    random.shuffle(shuffled_events)
    alerts_shuffled = rule.evaluate(shuffled_events)
    assert len(alerts_shuffled) == 1
    assert alerts_shuffled[0].fingerprint == alerts_reversed[0].fingerprint


# 11. Exact boundary conditions for configured thresholds
def test_boundary_failure_window_exact_and_exceeded():
    rule = SuspiciousAuthSequenceRule(failure_window_seconds=60.0, success_window_seconds=300.0)
    base_time = datetime(2026, 10, 26, 8, 0, 0, tzinfo=timezone.utc)

    # Case A: Exactly 60.0 seconds span between 1st and 5th failure
    exact_events = [
        make_event("e1", base_time + timedelta(seconds=0), "failure"),
        make_event("e2", base_time + timedelta(seconds=10), "failure"),
        make_event("e3", base_time + timedelta(seconds=20), "failure"),
        make_event("e4", base_time + timedelta(seconds=30), "failure"),
        make_event("e5", base_time + timedelta(seconds=60.0), "failure"),
        make_event("s1", base_time + timedelta(seconds=70), "success"),
    ]
    alerts_exact = rule.evaluate(exact_events)
    assert len(alerts_exact) == 1, "Exactly 60.0s failure span must trigger alert"

    # Case B: 60.1 seconds span (exceeds threshold by 100ms)
    exceeded_events = [
        make_event("e1", base_time + timedelta(seconds=0), "failure"),
        make_event("e2", base_time + timedelta(seconds=10), "failure"),
        make_event("e3", base_time + timedelta(seconds=20), "failure"),
        make_event("e4", base_time + timedelta(seconds=30), "failure"),
        make_event("e5", base_time + timedelta(seconds=60.1), "failure"),
        make_event("s1", base_time + timedelta(seconds=70), "success"),
    ]
    alerts_exceeded = rule.evaluate(exceeded_events)
    assert len(alerts_exceeded) == 0, "60.1s failure span must not trigger alert"


def test_boundary_success_delay_exact_and_exceeded():
    rule = SuspiciousAuthSequenceRule(failure_window_seconds=60.0, success_window_seconds=300.0)
    base_time = datetime(2026, 10, 26, 8, 0, 0, tzinfo=timezone.utc)

    # 5 failures from 0 to 20 seconds. Last failure is at t=20.0s.
    failures = [
        make_event(f"e{i+1}", base_time + timedelta(seconds=i * 5), "failure")
        for i in range(5)
    ]

    # Exactly 300.0s after last failure -> t = 20.0 + 300.0 = 320.0s
    exact_succ = make_event("s_exact", base_time + timedelta(seconds=320.0), "success")
    alerts_exact = rule.evaluate(failures + [exact_succ])
    assert len(alerts_exact) == 1, "Success exactly 300.0s after failures must trigger alert"

    # 300.1s after last failure -> t = 20.0 + 300.1 = 320.1s
    exceeded_succ = make_event("s_over", base_time + timedelta(seconds=320.1), "success")
    alerts_over = rule.evaluate(failures + [exceeded_succ])
    assert len(alerts_over) == 0, "Success 300.1s after failures must not trigger alert"


# 12. Invalid, missing, or unrelated event fields handled safely
def test_unrelated_and_malformed_events_handled_safely():
    rule = SuspiciousAuthSequenceRule()
    base_time = datetime(2026, 10, 26, 8, 0, 0, tzinfo=timezone.utc)

    mixed_events = [
        # Network event (unrelated)
        SecurityEvent(
            event_id="net-1",
            timestamp=base_time,
            event_type="network",
            action="connection",
            status="success",
            user="system",
            source_ip="198.51.100.42",
        ),
        # Auth event with logout action (unrelated)
        SecurityEvent(
            event_id="auth-logout",
            timestamp=base_time + timedelta(seconds=1),
            event_type="authentication",
            action="logout",
            status="success",
            user="secops_admin",
            source_ip="198.51.100.42",
        ),
        # Auth event with non-standard status
        SecurityEvent(
            event_id="auth-denied",
            timestamp=base_time + timedelta(seconds=2),
            event_type="authentication",
            action="login",
            status="denied",
            user="secops_admin",
            source_ip="198.51.100.42",
        ),
        # Valid 5 failures
        make_event("f1", base_time + timedelta(seconds=5), "failure"),
        make_event("f2", base_time + timedelta(seconds=10), "failure"),
        make_event("f3", base_time + timedelta(seconds=15), "failure"),
        make_event("f4", base_time + timedelta(seconds=20), "failure"),
        make_event("f5", base_time + timedelta(seconds=25), "failure"),
        # Success
        make_event("s1", base_time + timedelta(seconds=30), "success"),
    ]

    alerts = rule.evaluate(mixed_events)
    assert len(alerts) == 1
    assert alerts[0].supporting_event_ids == ("f1", "f2", "f3", "f4", "f5", "s1")
