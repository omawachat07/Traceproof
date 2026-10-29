"""Event Parser and Timestamp Normalizer for TraceProof."""

from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from traceproof.models.event import SecurityEvent
from traceproof.parser.exceptions import (
    EventParsingError,
    InvalidFieldError,
    MissingFieldError,
    TimestampParsingError,
)

REQUIRED_FIELDS = [
    "event_id",
    "timestamp",
    "event_type",
    "action",
    "status",
    "user",
    "source_ip",
]

ALLOWED_STATUSES = {"success", "failure", "unknown", "error", "denied"}
ALLOWED_SEVERITIES = {"informational", "low", "medium", "high", "critical"}


def normalize_timestamp(raw: Any) -> datetime:
    """Parse various timestamp representations into a timezone-aware UTC datetime.

    Supported formats:
    - datetime instances (naive assumed UTC, aware converted to UTC)
    - ISO 8601 strings (e.g., '2026-10-26T12:00:00Z', '2026-10-26T12:00:00+00:00')
    - Standard SQL-like date-time strings ('YYYY-MM-DD HH:MM:SS')
    - Syslog timestamp strings ('Oct 26 12:00:00')
    - Epoch timestamps (int or float, seconds or milliseconds)
    """
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        raise TimestampParsingError(raw, "Timestamp cannot be empty")

    if isinstance(raw, datetime):
        if raw.tzinfo is None:
            return raw.replace(tzinfo=timezone.utc)
        return raw.astimezone(timezone.utc)

    # Epoch integer or float (seconds or milliseconds)
    if isinstance(raw, (int, float)):
        try:
            # If timestamp exceeds 1e11 (~year 5138 in seconds), assume milliseconds
            epoch_seconds = raw / 1000.0 if raw > 1e11 else float(raw)
            return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError) as err:
            raise TimestampParsingError(raw, f"Invalid epoch value: {err}") from err

    if isinstance(raw, str):
        cleaned = raw.strip()

        # Check numeric string representation of epoch
        if cleaned.replace(".", "", 1).isdigit():
            try:
                num = float(cleaned)
                epoch_seconds = num / 1000.0 if num > 1e11 else num
                return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc)
            except (OverflowError, OSError, ValueError):
                pass

        # Try ISO 8601 (handles 'Z' and offsets in Python 3.11+)
        try:
            dt = datetime.fromisoformat(cleaned)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            pass

        # Fallback formats
        candidate_formats = [
            ("%Y-%m-%d %H:%M:%S", False),
            ("%Y/%m/%d %H:%M:%S", False),
            ("%d/%b/%Y:%H:%M:%S %z", False),
            ("%Y %b %d %H:%M:%S", True),  # Syslog with prepended year to avoid Python 3.14/3.15 deprecation
        ]

        for fmt, prepend_year in candidate_formats:
            try:
                target_str = f"{datetime.now(timezone.utc).year} {cleaned}" if prepend_year else cleaned
                dt = datetime.strptime(target_str, fmt)

                if dt.tzinfo is None:
                    return dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc)
            except ValueError:
                continue

        raise TimestampParsingError(raw, "Format does not match any known timestamp specification")

    raise TimestampParsingError(raw, f"Unsupported timestamp type '{type(raw).__name__}'")


def validate_ip_address(ip_value: Any, field_name: str) -> str:
    """Validate that the value represents a valid IPv4 or IPv6 address."""
    if not isinstance(ip_value, str) or not ip_value.strip():
        raise InvalidFieldError(field_name, "IP address must be a non-empty string")
    try:
        ipaddress.ip_address(ip_value.strip())
        return ip_value.strip()
    except ValueError as err:
        raise InvalidFieldError(field_name, f"Malformed IP address '{ip_value}': {err}") from err


def validate_port(port_value: Any, field_name: str) -> Optional[int]:
    """Validate TCP/UDP port number (1-65535) if provided."""
    if port_value is None:
        return None
    try:
        port_int = int(port_value)
    except (ValueError, TypeError) as err:
        raise InvalidFieldError(field_name, f"Port must be an integer, got '{port_value}'") from err

    if not (1 <= port_int <= 65535):
        raise InvalidFieldError(field_name, f"Port '{port_int}' out of valid range (1-65535)")
    return port_int


def parse_event(raw_input: Union[Dict[str, Any], str]) -> SecurityEvent:
    """Parse raw security event dictionary or JSON string into a normalized SecurityEvent object."""
    if isinstance(raw_input, str):
        try:
            data = json.loads(raw_input)
        except json.JSONDecodeError as err:
            raise EventParsingError(f"Invalid JSON string: {err}") from err
    elif isinstance(raw_input, dict):
        data = raw_input
    else:
        raise EventParsingError(f"Expected dict or JSON string, received '{type(raw_input).__name__}'")

    # Check for missing required fields
    for field_name in REQUIRED_FIELDS:
        if field_name not in data or data[field_name] is None:
            raise MissingFieldError(field_name)
        if isinstance(data[field_name], str) and not data[field_name].strip():
            raise MissingFieldError(field_name)

    # Validate and normalize required string fields
    event_id = str(data["event_id"]).strip()
    event_type = str(data["event_type"]).strip().lower()
    action = str(data["action"]).strip().lower()
    user = str(data["user"]).strip()

    # Validate status
    status = str(data["status"]).strip().lower()
    if status not in ALLOWED_STATUSES:
        raise InvalidFieldError(
            "status",
            f"Value '{status}' is not supported. Allowed: {sorted(ALLOWED_STATUSES)}",
        )

    # Normalize timestamp
    normalized_ts = normalize_timestamp(data["timestamp"])

    # Validate IP addresses
    source_ip = validate_ip_address(data["source_ip"], "source_ip")

    destination_ip = None
    if data.get("destination_ip"):
        destination_ip = validate_ip_address(data["destination_ip"], "destination_ip")

    # Validate Ports
    source_port = validate_port(data.get("source_port"), "source_port")
    destination_port = validate_port(data.get("destination_port"), "destination_port")

    # Validate severity
    severity = str(data.get("severity", "low")).strip().lower()
    if severity not in ALLOWED_SEVERITIES:
        raise InvalidFieldError(
            "severity",
            f"Value '{severity}' is not supported. Allowed: {sorted(ALLOWED_SEVERITIES)}",
        )

    # Details mapping
    details = data.get("details", {})
    if not isinstance(details, dict):
        raise InvalidFieldError("details", "Field 'details' must be a dictionary")

    return SecurityEvent(
        event_id=event_id,
        timestamp=normalized_ts,
        event_type=event_type,
        action=action,
        status=status,
        user=user,
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_port=source_port,
        destination_port=destination_port,
        severity=severity,
        details=details,
        raw_event=data,
    )


def parse_events_file(file_path: Union[str, Path]) -> List[SecurityEvent]:
    """Parse a file containing JSON array or JSON Lines into a list of SecurityEvent objects."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Event file not found: {path}")

    content = path.read_text(encoding="utf-8").strip()
    if not content:
        return []

    # Check if JSON array
    if content.startswith("["):
        raw_list = json.loads(content)
        if not isinstance(raw_list, list):
            raise EventParsingError("Expected JSON array at root of file")
        return [parse_event(item) for item in raw_list]

    # Otherwise treat as JSON Lines (one JSON object per line)
    events: List[SecurityEvent] = []
    for line_num, line in enumerate(content.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            events.append(parse_event(line))
        except EventParsingError as err:
            raise EventParsingError(f"Error on line {line_num}: {err}") from err

    return events
