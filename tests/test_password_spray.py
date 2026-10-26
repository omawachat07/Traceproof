"""Automated tests for Detection Rule AUTH-002 (Password Spraying Indicator)."""

from datetime import datetime, timedelta, timezone
import random
from typing import List

import pytest

from traceproof.detections.password_spray import PasswordSprayingRule
from traceproof.models.event import SecurityEvent


def make_spray_event(
    event_id: str,
    timestamp: datetime,
    user: str,
    source_ip: str = "203.0.113.88",
    status: str = "failure",
    event_type: str = "authentication",
    action: str = "login",
) -> SecurityEvent:
    return SecurityEvent(
        event_id=event_id,
        timestamp=timestamp,
        event_type=event_type,
        action=action,
        status=status,
        user=user,
        source_ip=source_ip,
        destination_ip="10.0.1.20",
        source_port=49000,
        destination_port=443,
        severity="low",
    )


# 1. Positive: 5 failed logins across 5 distinct usernames from single IP
def test_password_spray_positive():
    rule = PasswordSprayingRule()
    base = datetime(2026, 10, 26, 9, 0, 0, tzinfo=timezone.utc)

    users = ["user1", "user2", "user3", "user4", "user5"]
    events = [
        make_spray_event(f"e{i}", base + timedelta(seconds=i * 10), u)
        for i, u in enumerate(users)
    ]

    alerts = rule.evaluate(events)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_id == "AUTH-002"
    assert alert.source_ip == "203.0.113.88"
    assert alert.observed_failures_count == 5
    assert len(alert.supporting_event_ids) == 5
    assert alert.observed_time_window["distinct_users_count"] == 5
    assert "Observed 5 failed login attempts targeting 5 distinct usernames" in alert.explanation


# 2. Negative: Only 4 distinct usernames
def test_password_spray_below_distinct_users_threshold():
    rule = PasswordSprayingRule(min_distinct_users=5)
    base = datetime(2026, 10, 26, 9, 0, 0, tzinfo=timezone.utc)

    # 5 failures, but only 4 distinct users (user1 repeated)
    users = ["user1", "user2", "user3", "user4", "user1"]
    events = [
        make_spray_event(f"e{i}", base + timedelta(seconds=i * 10), u)
        for i, u in enumerate(users)
    ]

    alerts = rule.evaluate(events)
    assert len(alerts) == 0


# 3. Negative: Repeated failures on same username (vertical brute-force, not spray)
def test_password_spray_single_user_repeats():
    rule = PasswordSprayingRule(min_distinct_users=5)
    base = datetime(2026, 10, 26, 9, 0, 0, tzinfo=timezone.utc)

    events = [
        make_spray_event(f"e{i}", base + timedelta(seconds=i * 10), "victim_admin")
        for i in range(10)
    ]

    alerts = rule.evaluate(events)
    assert len(alerts) == 0


# 4. Negative: Failures outside the 5-minute window (exceeds 300s)
def test_password_spray_exceeds_window():
    rule = PasswordSprayingRule(min_distinct_users=5, window_seconds=300.0)
    base = datetime(2026, 10, 26, 9, 0, 0, tzinfo=timezone.utc)

    # 5 distinct users, but span is 305 seconds
    users = ["u1", "u2", "u3", "u4", "u5"]
    offsets = [0, 50, 100, 200, 305]
    events = [
        make_spray_event(f"e{i}", base + timedelta(seconds=off), u)
        for i, (off, u) in enumerate(zip(offsets, users))
    ]

    alerts = rule.evaluate(events)
    assert len(alerts) == 0


# 5. Exact boundary: Exactly 5 distinct users at exactly 300.0s window
def test_password_spray_exact_window_boundary():
    rule = PasswordSprayingRule(min_distinct_users=5, window_seconds=300.0)
    base = datetime(2026, 10, 26, 9, 0, 0, tzinfo=timezone.utc)

    users = ["u1", "u2", "u3", "u4", "u5"]
    offsets = [0, 50, 100, 200, 300.0]
    events = [
        make_spray_event(f"e{i}", base + timedelta(seconds=off), u)
        for i, (off, u) in enumerate(zip(offsets, users))
    ]

    alerts = rule.evaluate(events)
    assert len(alerts) == 1, "Exactly 300.0s window boundary must trigger alert"


# 6. Source IP isolation: 2 IPs with 3 users each do not conflate
def test_password_spray_ip_isolation():
    rule = PasswordSprayingRule(min_distinct_users=5)
    base = datetime(2026, 10, 26, 9, 0, 0, tzinfo=timezone.utc)

    # IP A has 3 distinct users
    events_a = [
        make_spray_event(f"ea{i}", base + timedelta(seconds=i * 5), f"user_a_{i}", source_ip="203.0.113.1")
        for i in range(3)
    ]
    # IP B has 3 distinct users
    events_b = [
        make_spray_event(f"eb{i}", base + timedelta(seconds=i * 5), f"user_b_{i}", source_ip="203.0.113.2")
        for i in range(3)
    ]

    alerts = rule.evaluate(events_a + events_b)
    assert len(alerts) == 0


# 7. Shuffled and reverse order
def test_password_spray_shuffled_and_reversed():
    rule = PasswordSprayingRule()
    base = datetime(2026, 10, 26, 9, 0, 0, tzinfo=timezone.utc)

    users = ["u1", "u2", "u3", "u4", "u5", "u6"]
    events = [
        make_spray_event(f"e{i}", base + timedelta(seconds=i * 10), u)
        for i, u in enumerate(users)
    ]

    # Reversed
    alerts_rev = rule.evaluate(list(reversed(events)))
    assert len(alerts_rev) == 1

    # Shuffled
    shuffled = list(events)
    random.seed(42)
    random.shuffle(shuffled)
    alerts_shuf = rule.evaluate(shuffled)
    assert len(alerts_shuf) == 1
    assert alerts_shuf[0].fingerprint == alerts_rev[0].fingerprint


# 8. Success events ignored (failures only)
def test_password_spray_ignores_success_events():
    rule = PasswordSprayingRule(min_distinct_users=5)
    base = datetime(2026, 10, 26, 9, 0, 0, tzinfo=timezone.utc)

    # 3 failures and 2 successes
    events = [
        make_spray_event("e1", base, "u1", status="failure"),
        make_spray_event("e2", base + timedelta(seconds=10), "u2", status="failure"),
        make_spray_event("e3", base + timedelta(seconds=20), "u3", status="failure"),
        make_spray_event("e4", base + timedelta(seconds=30), "u4", status="success"),
        make_spray_event("e5", base + timedelta(seconds=40), "u5", status="success"),
    ]

    alerts = rule.evaluate(events)
    assert len(alerts) == 0


# 9. Missing fields and malformed events handled safely
def test_password_spray_malformed_events():
    rule = PasswordSprayingRule()
    base = datetime(2026, 10, 26, 9, 0, 0, tzinfo=timezone.utc)

    bad_events = [
        # Missing user
        SecurityEvent(
            event_id="bad1",
            timestamp=base,
            event_type="authentication",
            action="login",
            status="failure",
            user="",
            source_ip="203.0.113.88",
        ),
        # Non-auth type
        SecurityEvent(
            event_id="bad2",
            timestamp=base,
            event_type="network",
            action="login",
            status="failure",
            user="user1",
            source_ip="203.0.113.88",
        ),
        None,
        "not-an-event",
    ]

    alerts = rule.evaluate(bad_events)
    assert len(alerts) == 0
