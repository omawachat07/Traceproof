"""Tests for the event parser and timestamp normalizer."""

from datetime import datetime, timezone
from pathlib import Path
import pytest

from traceproof.parser.event_parser import (
    normalize_timestamp,
    parse_event,
    parse_events_file,
)
from traceproof.parser.exceptions import (
    EventParsingError,
    InvalidFieldError,
    MissingFieldError,
    TimestampParsingError,
)


@pytest.fixture
def valid_event_dict():
    """Returns a valid event dictionary."""
    return {
        "event_id": "evt-100",
        "timestamp": "2026-10-26T08:14:10Z",
        "event_type": "authentication",
        "action": "login",
        "status": "failure",
        "user": "secops_admin",
        "source_ip": "198.51.100.42",
        "destination_ip": "10.0.1.15",
        "source_port": 54101,
        "destination_port": 22,
        "severity": "low",
        "details": {"attempt": 1},
    }


# ==========================================
# 1. Timestamp Normalization Tests
# ==========================================

def test_normalize_timestamp_iso_utc():
    ts = normalize_timestamp("2026-10-26T08:14:10Z")
    assert ts == datetime(2026, 10, 26, 8, 14, 10, tzinfo=timezone.utc)


def test_normalize_timestamp_iso_with_offset():
    ts = normalize_timestamp("2026-10-26T10:14:10+02:00")
    assert ts == datetime(2026, 10, 26, 8, 14, 10, tzinfo=timezone.utc)


def test_normalize_timestamp_sql_format():
    ts = normalize_timestamp("2026-10-26 08:14:10")
    assert ts == datetime(2026, 10, 26, 8, 14, 10, tzinfo=timezone.utc)


def test_normalize_timestamp_epoch_seconds():
    # 1761466450 = 2025-10-26 08:14:10 UTC (approx)
    epoch = 1761466450
    ts = normalize_timestamp(epoch)
    assert ts.tzinfo == timezone.utc
    assert int(ts.timestamp()) == epoch


def test_normalize_timestamp_epoch_milliseconds():
    epoch_ms = 1761466450000
    ts = normalize_timestamp(epoch_ms)
    assert ts.tzinfo == timezone.utc
    assert int(ts.timestamp()) == 1761466450


def test_normalize_timestamp_invalid():
    with pytest.raises(TimestampParsingError):
        normalize_timestamp("invalid-date-string")

    with pytest.raises(TimestampParsingError):
        normalize_timestamp("")

    with pytest.raises(TimestampParsingError):
        normalize_timestamp(None)


# ==========================================
# 2. Valid Event Parsing Tests
# ==========================================

def test_parse_valid_event(valid_event_dict):
    event = parse_event(valid_event_dict)
    assert event.event_id == "evt-100"
    assert event.user == "secops_admin"
    assert event.source_ip == "198.51.100.42"
    assert event.destination_ip == "10.0.1.15"
    assert event.status == "failure"
    assert event.source_port == 54101
    assert event.destination_port == 22


def test_parse_valid_event_ipv6(valid_event_dict):
    valid_event_dict["source_ip"] = "2001:db8::1"
    event = parse_event(valid_event_dict)
    assert event.source_ip == "2001:db8::1"


def test_parse_valid_event_minimal():
    minimal = {
        "event_id": "evt-min-1",
        "timestamp": "2026-10-26T12:00:00Z",
        "event_type": "network",
        "action": "connect",
        "status": "success",
        "user": "system",
        "source_ip": "127.0.0.1",
    }
    event = parse_event(minimal)
    assert event.event_id == "evt-min-1"
    assert event.destination_ip is None
    assert event.source_port is None
    assert event.severity == "low"
    assert event.details == {}


# ==========================================
# 3. Missing Fields Tests
# ==========================================

@pytest.mark.parametrize(
    "missing_field",
    [
        "event_id",
        "timestamp",
        "event_type",
        "action",
        "status",
        "user",
        "source_ip",
    ],
)
def test_parse_missing_required_field(valid_event_dict, missing_field):
    del valid_event_dict[missing_field]
    with pytest.raises(MissingFieldError) as exc_info:
        parse_event(valid_event_dict)
    assert exc_info.value.field_name == missing_field


@pytest.mark.parametrize(
    "empty_field",
    [
        "event_id",
        "timestamp",
        "event_type",
        "action",
        "status",
        "user",
        "source_ip",
    ],
)
def test_parse_empty_string_required_field(valid_event_dict, empty_field):
    valid_event_dict[empty_field] = "   "
    with pytest.raises((MissingFieldError, TimestampParsingError)):
        parse_event(valid_event_dict)


# ==========================================
# 4. Invalid Fields Tests
# ==========================================

def test_parse_invalid_ip(valid_event_dict):
    valid_event_dict["source_ip"] = "999.999.999.999"
    with pytest.raises(InvalidFieldError) as exc:
        parse_event(valid_event_dict)
    assert exc.value.field_name == "source_ip"


def test_parse_invalid_port(valid_event_dict):
    valid_event_dict["destination_port"] = 70000
    with pytest.raises(InvalidFieldError) as exc:
        parse_event(valid_event_dict)
    assert exc.value.field_name == "destination_port"


def test_parse_invalid_status(valid_event_dict):
    valid_event_dict["status"] = "unauthorized_custom"
    with pytest.raises(InvalidFieldError) as exc:
        parse_event(valid_event_dict)
    assert exc.value.field_name == "status"


def test_parse_invalid_severity(valid_event_dict):
    valid_event_dict["severity"] = "ultra-high"
    with pytest.raises(InvalidFieldError) as exc:
        parse_event(valid_event_dict)
    assert exc.value.field_name == "severity"


def test_parse_invalid_details_type(valid_event_dict):
    valid_event_dict["details"] = "not-a-dict"
    with pytest.raises(InvalidFieldError) as exc:
        parse_event(valid_event_dict)
    assert exc.value.field_name == "details"


def test_parse_invalid_json_string():
    with pytest.raises(EventParsingError):
        parse_event("{corrupt-json")


# ==========================================
# 5. Sample Dataset Verification
# ==========================================

def test_parse_sample_bruteforce_file():
    sample_path = Path("data/samples/auth_bruteforce_sample.json")
    assert sample_path.exists(), "Sample file must exist"

    events = parse_events_file(sample_path)
    assert len(events) == 6

    # Verify 5 failures followed by 1 success
    statuses = [e.status for e in events]
    assert statuses == ["failure", "failure", "failure", "failure", "failure", "success"]

    # Verify consistent target and attacker
    for e in events:
        assert e.user == "secops_admin"
        assert e.source_ip == "198.51.100.42"
        assert e.destination_ip == "10.0.1.15"

    # Verify timestamps are strictly ascending
    timestamps = [e.timestamp for e in events]
    assert timestamps == sorted(timestamps)
