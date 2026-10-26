"""Tests for TraceProof data models."""

from datetime import datetime, timezone
from traceproof.models.event import SecurityEvent


def test_security_event_creation():
    """Verify SecurityEvent instantiation with full fields."""
    dt = datetime(2026, 10, 26, 8, 14, 10, tzinfo=timezone.utc)
    event = SecurityEvent(
        event_id="evt-001",
        timestamp=dt,
        event_type="authentication",
        action="login",
        status="failure",
        user="analyst",
        source_ip="192.168.1.100",
        destination_ip="10.0.0.1",
        source_port=52000,
        destination_port=22,
        severity="medium",
        details={"reason": "bad_password"},
        raw_event={"raw": True},
    )

    assert event.event_id == "evt-001"
    assert event.timestamp == dt
    assert event.user == "analyst"
    assert event.source_ip == "192.168.1.100"
    assert event.severity == "medium"
    assert event.details["reason"] == "bad_password"


def test_security_event_to_dict():
    """Verify serialization to dictionary and UTC ISO-8601 formatting."""
    dt = datetime(2026, 10, 26, 8, 14, 10, tzinfo=timezone.utc)
    event = SecurityEvent(
        event_id="evt-001",
        timestamp=dt,
        event_type="authentication",
        action="login",
        status="success",
        user="admin",
        source_ip="10.0.0.5",
    )

    data = event.to_dict()
    assert data["event_id"] == "evt-001"
    assert data["timestamp"] == "2026-10-26T08:14:10Z"
    assert data["status"] == "success"
    assert data["severity"] == "low"
    assert data["destination_ip"] is None
