"""Storage and Collector Regression Tests for Telemetry Integrity.

Verifies:
1. Duplicate event ingestion idempotency: duplicate events never corrupt data or create duplicate alerts.
2. Collector watermark resume: mid-batch interruption resumes strictly after the last committed watermark.
3. Missing fields in raw events remain null/None without fabricating fake telemetry.
"""

from datetime import datetime, timezone
import sqlite3
import xml.etree.ElementTree as ET
import pytest

from traceproof.collector.normalizer import parse_event_xml_element
from traceproof.collector.windows import ChannelSpec, WindowsEventCollector
from traceproof.detections.engine import DetectionEngine
from traceproof.models.event import SecurityEvent
from traceproof.storage.repository import EventRepository


# ---------------------------------------------------------------------------
# 1. DUPLICATE INGESTION IDEMPOTENCY
# ---------------------------------------------------------------------------

def test_duplicate_event_ingestion_idempotency(tmp_path):
    """Ingesting the exact same event twice must not duplicate or corrupt records."""
    db_path = tmp_path / "test_idempotency.db"
    repo = EventRepository(db_path)

    event = SecurityEvent(
        event_id="win-corp-host-security-99001",
        timestamp=datetime.now(timezone.utc),
        event_type="authentication",
        action="logon",
        status="failure",
        user="test_auditor",
        source_ip="192.168.1.44",
        severity="medium",
        details={"channel": "Security", "record_id": 99001, "event_id": 4625},
        raw_event={"TargetUserName": "test_auditor", "IpAddress": "192.168.1.44"},
    )

    # First ingestion
    res1 = repo.ingest_events([event])
    assert res1.inserted == 1
    assert res1.duplicates == 0
    assert res1.total == 1

    # Second ingestion of identical event
    res2 = repo.ingest_events([event])
    assert res2.inserted == 0
    assert res2.duplicates == 1
    assert res2.total == 1

    # Verify database state
    stored_events = repo.get_events()
    assert len(stored_events) == 1
    assert stored_events[0].event_id == event.event_id
    assert stored_events[0].user == "test_auditor"
    assert stored_events[0].source_ip == "192.168.1.44"


def test_duplicate_alert_persistence_idempotency(tmp_path):
    """DetectionEngine evaluation must not insert duplicate alerts for identical source events."""
    db_path = tmp_path / "test_alert_idempotency.db"
    repo = EventRepository(db_path)
    engine = DetectionEngine()

    now = datetime.now(timezone.utc)
    events = [
        SecurityEvent(
            event_id=f"win-corp-host-sec-{i}",
            timestamp=now,
            event_type="account",
            action="created",
            status="success",
            user="admin_alice",
            source_ip=None,
            severity="medium",
            details={"event_id": 4720, "target_user_name": f"new_user_{i}", "subject_user_name": "admin_alice"},
        )
        for i in range(2)
    ]
    repo.ingest_events(events)

    # First detection pass
    exec1 = engine.evaluate_and_persist(repo)
    assert exec1.total_alerts_detected == 2
    assert exec1.new_alerts_saved == 2
    assert exec1.duplicate_alerts_ignored == 0
    assert len(repo.get_alerts()) == 2

    # Second detection pass over same repository events
    exec2 = engine.evaluate_and_persist(repo)
    assert exec2.total_alerts_detected == 2
    assert exec2.new_alerts_saved == 0
    assert exec2.duplicate_alerts_ignored == 2
    assert len(repo.get_alerts()) == 2


# ---------------------------------------------------------------------------
# 2. COLLECTOR WATERMARK RESUME
# ---------------------------------------------------------------------------

def test_collector_watermark_monotonically_advances(tmp_path):
    """Watermarks must advance accurately and resume collection without duplicates."""
    db_path = tmp_path / "test_watermarks.db"
    repo = EventRepository(db_path)

    channel = "Security"

    # Step 1: Initial watermark
    repo.update_collector_watermark(channel, last_record_id=1000, last_event_time="2026-10-29T10:00:00Z", events_collected_delta=10)
    assert repo.get_collector_watermark(channel) == 1000

    # Step 2: Collector processes a batch up to record 1050
    repo.update_collector_watermark(channel, last_record_id=1050, last_event_time="2026-10-29T10:05:00Z", events_collected_delta=50)
    assert repo.get_collector_watermark(channel) == 1050

    # Step 3: Stale/smaller record ID must not roll back the watermark
    repo.update_collector_watermark(channel, last_record_id=1020, last_event_time="2026-10-29T10:02:00Z", events_collected_delta=5)
    assert repo.get_collector_watermark(channel) == 1050

    # Step 4: Verify persistence across fresh repository connections
    repo_new = EventRepository(db_path)
    assert repo_new.get_collector_watermark(channel) == 1050
    watermarks = repo_new.get_all_collector_watermarks()
    assert watermarks[channel]["events_collected"] == 65


def test_collector_resume_query_boundary(tmp_path, monkeypatch):
    """Collector must start queries strictly greater than the recorded watermark."""
    import subprocess
    db_path = tmp_path / "test_query_boundary.db"
    repo = EventRepository(db_path)
    repo.update_collector_watermark("System", last_record_id=5000, last_event_time=None, events_collected_delta=0)

    collector = WindowsEventCollector()
    spec = ChannelSpec(
        channel_name="System",
        display_name="Windows System Log",
        filter_expr="EventID=7045",
        event_ids=["7045"],
        description="System services",
    )

    captured_cmds = []

    def mock_run(cmd, **kwargs):
        captured_cmds.append(cmd)
        class MockResult:
            returncode = 0
            stdout = ""
            stderr = ""
        return MockResult()

    monkeypatch.setattr(subprocess, "run", mock_run)

    current_wm = collector.initialize_watermark("System", repo)
    assert current_wm == 5000

    collector.collect_channel_events(spec, current_wm)
    assert len(captured_cmds) == 1
    # Verify XPath filter queries EventRecordID > 5000
    cmd_str = " ".join(captured_cmds[0])
    assert "EventRecordID > 5000" in cmd_str


# ---------------------------------------------------------------------------
# 3. MISSING FIELD PRESERVATION & ZERO DATA FABRICATION
# ---------------------------------------------------------------------------

def test_missing_ip_and_port_remains_null():
    """Missing or dash IP addresses in raw Windows events must remain None, not fabricated."""
    xml_str = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System>
            <Provider Name="Microsoft-Windows-Security-Auditing"/>
            <EventID>4624</EventID>
            <EventRecordID>8811</EventRecordID>
            <Channel>Security</Channel>
            <Computer>CORP-WKSTN-02</Computer>
            <TimeCreated SystemTime="2026-10-29T12:00:00.000000Z"/>
        </System>
        <EventData>
            <Data Name="TargetUserName">local_console_user</Data>
            <Data Name="IpAddress">-</Data>
            <Data Name="IpPort">0</Data>
            <Data Name="LogonType">2</Data>
        </EventData>
    </Event>"""

    elem = ET.fromstring(xml_str)
    event = parse_event_xml_element(elem)

    assert event is not None
    assert event.user == "local_console_user"
    # source_ip and port must be None, NOT "127.0.0.1" or "0.0.0.0"
    assert event.source_ip is None
    assert "source_port" not in event.details


def test_missing_fields_storage_and_rule_evaluation_robustness(tmp_path):
    """Events with null fields must be persisted cleanly and evaluated without crashing rules."""
    db_path = tmp_path / "test_null_storage.db"
    repo = EventRepository(db_path)
    engine = DetectionEngine()

    null_event = SecurityEvent(
        event_id="null-ev-001",
        timestamp=datetime.now(timezone.utc),
        event_type="process",
        action="spawn",
        status="success",
        user="analyst_null",
        source_ip=None,
        destination_ip=None,
        source_port=None,
        destination_port=None,
        severity="low",
        details={},
        raw_event=None,
    )

    # Ingestion into SQLite
    repo.ingest_event(null_event)

    # Retrieval from SQLite: verify column values are null
    retrieved = repo.get_events()[0]
    assert retrieved.source_ip is None
    assert retrieved.destination_ip is None
    assert retrieved.source_port is None
    assert retrieved.destination_port is None

    # Evaluate across all 12 detection rules
    alerts = engine.evaluate([retrieved])
    # No false alerts fired on empty details and no crashes
    assert len(alerts) == 0
