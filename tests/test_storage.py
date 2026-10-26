"""Tests for TraceProof storage layer."""

from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import pytest

from traceproof.models.event import SecurityEvent
from traceproof.storage.db import init_db
from traceproof.storage.repository import EventRepository


def make_test_event(event_id: str, minutes_offset: int = 0) -> SecurityEvent:
    """Create a standardized SecurityEvent for storage testing."""
    dt = datetime(2026, 10, 26, 8, minutes_offset, 0, tzinfo=timezone.utc)
    return SecurityEvent(
        event_id=event_id,
        timestamp=dt,
        event_type="authentication",
        action="login",
        status="failure",
        user="test_admin",
        source_ip="198.51.100.42",
        destination_ip="10.0.1.15",
        source_port=54000 + minutes_offset,
        destination_port=22,
        severity="low",
        details={"attempt": minutes_offset, "reason": "bad_password"},
        raw_event={"original": True, "event_id": event_id},
    )


def test_init_db_in_memory():
    """Verify that SQLite schema initializes tables cleanly."""
    conn = init_db(":memory:")
    assert isinstance(conn, sqlite3.Connection)

    cursor = conn.cursor()
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
    tables = {row[0] for row in cursor.fetchall()}

    assert "events" in tables
    assert "alerts" in tables
    assert "alert_events" in tables
    assert "cases" in tables
    assert "case_alerts" in tables

    conn.close()


def test_init_db_file_backed(tmp_path: Path):
    """Verify file-backed SQLite database initialization."""
    db_file = tmp_path / "subdir" / "traceproof_test.db"
    conn = init_db(db_file)
    assert db_file.exists()

    cursor = conn.cursor()
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
    tables = {row[0] for row in cursor.fetchall()}
    assert "events" in tables
    assert "alerts" in tables
    conn.close()


def test_ingest_event_persistence_and_retrieval():
    """Verify inserting and retrieving normalized events in chronological order."""
    repo = EventRepository(":memory:")

    ev1 = make_test_event("evt-001", minutes_offset=10)
    ev2 = make_test_event("evt-002", minutes_offset=5)
    ev3 = make_test_event("evt-003", minutes_offset=20)

    # Ingest unordered
    res = repo.ingest_events([ev1, ev2, ev3])
    assert res.inserted == 3
    assert res.duplicates == 0
    assert res.total == 3

    # Retrieve all events - should be sorted chronologically by timestamp
    events = repo.get_events()
    assert len(events) == 3
    assert [e.event_id for e in events] == ["evt-002", "evt-001", "evt-003"]

    # Verify field integrity
    fetched_ev1 = repo.get_event_by_id("evt-001")
    assert fetched_ev1 is not None
    assert fetched_ev1.user == "test_admin"
    assert fetched_ev1.source_ip == "198.51.100.42"
    assert fetched_ev1.details["reason"] == "bad_password"
    assert fetched_ev1.raw_event["original"] is True
    assert fetched_ev1.timestamp == datetime(2026, 10, 26, 8, 10, 0, tzinfo=timezone.utc)

    repo.close()


def test_duplicate_event_handling_and_idempotency():
    """Verify that repeated ingestion of identical event IDs does not create duplicates (Scenario 8)."""
    repo = EventRepository(":memory:")

    events = [
        make_test_event("evt-100", 1),
        make_test_event("evt-101", 2),
    ]

    # First ingestion
    first_res = repo.ingest_events(events)
    assert first_res.inserted == 2
    assert first_res.duplicates == 0

    # Repeated ingestion with the same events
    second_res = repo.ingest_events(events)
    assert second_res.inserted == 0
    assert second_res.duplicates == 2
    assert second_res.total == 2

    # Verify database still only contains 2 events
    stored_events = repo.get_events()
    assert len(stored_events) == 2

    # Single event duplicate check
    single_res = repo.ingest_event(make_test_event("evt-100", 1))
    assert single_res is False

    repo.close()


def test_filtered_retrieval():
    """Verify filtering events by user, source IP, or event type."""
    repo = EventRepository(":memory:")

    ev_admin = make_test_event("evt-adm", 1)
    ev_user = SecurityEvent(
        event_id="evt-usr",
        timestamp=datetime(2026, 10, 26, 8, 2, 0, tzinfo=timezone.utc),
        event_type="authentication",
        action="login",
        status="failure",
        user="regular_user",
        source_ip="203.0.113.5",
    )

    repo.ingest_events([ev_admin, ev_user])

    admin_events = repo.get_events(user="test_admin")
    assert len(admin_events) == 1
    assert admin_events[0].event_id == "evt-adm"

    ip_events = repo.get_events(source_ip="203.0.113.5")
    assert len(ip_events) == 1
    assert ip_events[0].event_id == "evt-usr"

    repo.close()
