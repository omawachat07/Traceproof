"""Automated tests for Detection Rule AUTH-003 (Distributed Authentication Attempts)."""

from datetime import datetime, timedelta, timezone
import random

import pytest

from traceproof.detections.distributed_auth import DistributedAuthAttemptsRule
from traceproof.models.event import SecurityEvent


def make_dist_event(
    event_id: str,
    timestamp: datetime,
    source_ip: str,
    user: str = "it_admin",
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
        destination_ip="10.0.1.15",
        source_port=52000,
        destination_port=22,
        severity="low",
    )


# 1. Positive: 5 failed logins against 1 user from 3 distinct IPs within 300s
def test_distributed_auth_positive():
    rule = DistributedAuthAttemptsRule(min_failures=5, min_distinct_ips=3, window_seconds=300.0)
    base = datetime(2026, 10, 26, 9, 30, 0, tzinfo=timezone.utc)

    # 5 failures from 3 distinct IPs: IP1, IP2, IP3, IP1, IP2
    ips = [
        "198.51.100.10",
        "198.51.100.20",
        "198.51.100.30",
        "198.51.100.10",
        "198.51.100.20",
    ]
    events = [
        make_dist_event(f"e{i}", base + timedelta(seconds=i * 10), ip)
        for i, ip in enumerate(ips)
    ]

    alerts = rule.evaluate(events)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_id == "AUTH-003"
    assert alert.username == "it_admin"
    assert alert.observed_failures_count == 5
    assert len(alert.supporting_event_ids) == 5
    assert alert.observed_time_window["distinct_ips_count"] == 3
    assert alert.severity == "high"


# 2. Negative: 5 failures, but only 2 distinct IPs (below min_distinct_ips=3)
def test_distributed_auth_insufficient_distinct_ips():
    rule = DistributedAuthAttemptsRule(min_failures=5, min_distinct_ips=3)
    base = datetime(2026, 10, 26, 9, 30, 0, tzinfo=timezone.utc)

    # 5 failures alternating between only 2 IPs
    ips = ["198.51.100.10", "198.51.100.20"] * 3
    events = [
        make_dist_event(f"e{i}", base + timedelta(seconds=i * 10), ip)
        for i, ip in enumerate(ips[:5])
    ]

    alerts = rule.evaluate(events)
    assert len(alerts) == 0


# 3. Negative: 4 distinct IPs, but only 4 failures (below min_failures=5)
def test_distributed_auth_insufficient_failures():
    rule = DistributedAuthAttemptsRule(min_failures=5, min_distinct_ips=3)
    base = datetime(2026, 10, 26, 9, 30, 0, tzinfo=timezone.utc)

    ips = [
        "198.51.100.10",
        "198.51.100.20",
        "198.51.100.30",
        "198.51.100.40",
    ]
    events = [
        make_dist_event(f"e{i}", base + timedelta(seconds=i * 10), ip)
        for i, ip in enumerate(ips)
    ]

    alerts = rule.evaluate(events)
    assert len(alerts) == 0


# 4. Negative: Exceeds 300s window
def test_distributed_auth_exceeds_window():
    rule = DistributedAuthAttemptsRule(min_failures=5, min_distinct_ips=3, window_seconds=300.0)
    base = datetime(2026, 10, 26, 9, 30, 0, tzinfo=timezone.utc)

    ips = [
        "198.51.100.10",
        "198.51.100.20",
        "198.51.100.30",
        "198.51.100.10",
        "198.51.100.20",
    ]
    # Span is 310 seconds
    offsets = [0, 50, 100, 200, 310]
    events = [
        make_dist_event(f"e{i}", base + timedelta(seconds=off), ip)
        for i, (off, ip) in enumerate(zip(offsets, ips))
    ]

    alerts = rule.evaluate(events)
    assert len(alerts) == 0


# 5. Exact boundary: Exactly 5 failures from 3 IPs at exactly 300.0s window
def test_distributed_auth_exact_window_boundary():
    rule = DistributedAuthAttemptsRule(min_failures=5, min_distinct_ips=3, window_seconds=300.0)
    base = datetime(2026, 10, 26, 9, 30, 0, tzinfo=timezone.utc)

    ips = [
        "198.51.100.10",
        "198.51.100.20",
        "198.51.100.30",
        "198.51.100.10",
        "198.51.100.20",
    ]
    offsets = [0, 50, 100, 200, 300.0]
    events = [
        make_dist_event(f"e{i}", base + timedelta(seconds=off), ip)
        for i, (off, ip) in enumerate(zip(offsets, ips))
    ]

    alerts = rule.evaluate(events)
    assert len(alerts) == 1, "Exactly 300.0s window must trigger alert"


# 6. User identity isolation: 2 distinct users do not combine
def test_distributed_auth_user_isolation():
    rule = DistributedAuthAttemptsRule(min_failures=5, min_distinct_ips=3)
    base = datetime(2026, 10, 26, 9, 30, 0, tzinfo=timezone.utc)

    # User A has 3 failures from 3 IPs
    events_a = [
        make_dist_event(f"ea{i}", base + timedelta(seconds=i * 5), f"198.51.100.{10+i}", user="user_a")
        for i in range(3)
    ]
    # User B has 3 failures from 3 IPs
    events_b = [
        make_dist_event(f"eb{i}", base + timedelta(seconds=i * 5), f"198.51.100.{20+i}", user="user_b")
        for i in range(3)
    ]

    alerts = rule.evaluate(events_a + events_b)
    assert len(alerts) == 0


# 7. Shuffled and reversed order
def test_distributed_auth_shuffled_and_reversed():
    rule = DistributedAuthAttemptsRule()
    base = datetime(2026, 10, 26, 9, 30, 0, tzinfo=timezone.utc)

    ips = ["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5"]
    events = [
        make_dist_event(f"e{i}", base + timedelta(seconds=i * 10), ip)
        for i, ip in enumerate(ips)
    ]

    alerts_rev = rule.evaluate(list(reversed(events)))
    assert len(alerts_rev) == 1

    shuffled = list(events)
    random.seed(42)
    random.shuffle(shuffled)
    alerts_shuf = rule.evaluate(shuffled)
    assert len(alerts_shuf) == 1
    assert alerts_shuf[0].fingerprint == alerts_rev[0].fingerprint


# 8. Malformed events handled safely
def test_distributed_auth_malformed_events():
    rule = DistributedAuthAttemptsRule()
    base = datetime(2026, 10, 26, 9, 30, 0, tzinfo=timezone.utc)

    bad_events = [
        SecurityEvent(
            event_id="b1",
            timestamp=base,
            event_type="authentication",
            action="login",
            status="failure",
            user="victim",
            source_ip="",  # Empty IP
        ),
        None,
        123,
    ]

    alerts = rule.evaluate(bad_events)
    assert len(alerts) == 0
