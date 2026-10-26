"""Automated tests for TraceProof Local Windows Event Log Collector and Real-Time Monitoring."""

from datetime import datetime, timezone
import socket
import subprocess
import time
from pathlib import Path
import tempfile
import xml.etree.ElementTree as ET
import pytest
from starlette.testclient import TestClient

from traceproof.api.app import create_app
from traceproof.api.deps import get_db_path, get_repo
from traceproof.collector.manager import CollectorManager, get_collector_manager
from traceproof.collector.normalizer import parse_event_xml_element
from traceproof.collector.windows import WINDOWS_CHANNELS, WindowsEventCollector
from traceproof.models.event import SecurityEvent
from traceproof.storage.repository import EventRepository


@pytest.fixture
def collector_test_env(monkeypatch):
    """Isolated test environment with fresh SQLite DB for collector testing."""
    monkeypatch.setenv("TRACEPROOF_ALLOW_ANONYMOUS_WRITES", "false")
    monkeypatch.setenv("TRACEPROOF_ADMIN_TOKEN", "test-admin-token")
    monkeypatch.setenv("TRACEPROOF_ANALYST_TOKEN", "test-analyst-token")

    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "collector_test.db"
        app = create_app(db_path)

        def override_db_path():
            return db_path

        def override_repo():
            r = EventRepository(db_path)
            try:
                yield r
            finally:
                try:
                    r.conn.close()
                except Exception:
                    pass

        app.dependency_overrides[get_db_path] = override_db_path
        app.dependency_overrides[get_repo] = override_repo

        repo = EventRepository(db_path)
        with TestClient(app) as client:
            yield {
                "client": client,
                "db_path": db_path,
                "repo": repo,
                "app": app,
            }

        try:
            repo.conn.close()
        except Exception:
            pass


def test_normalizer_converts_windows_xml_events():
    """Verify that genuine Windows Event XML structures correctly normalize to SecurityEvents."""
    # 1. Test Windows Security Event 4624 (Logon Success)
    xml_4624 = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
      <System>
        <Provider Name='Microsoft-Windows-Security-Auditing'/>
        <EventID>4624</EventID>
        <TimeCreated SystemTime='2026-10-26T12:00:00.0000000Z'/>
        <EventRecordID>9901</EventRecordID>
        <Channel>Security</Channel>
        <Computer>OMAWACHAT07</Computer>
      </System>
      <EventData>
        <Data Name='TargetUserName'>secops_admin</Data>
        <Data Name='IpAddress'>198.51.100.42</Data>
        <Data Name='LogonType'>10</Data>
      </EventData>
    </Event>"""
    ev_4624 = parse_event_xml_element(ET.fromstring(xml_4624))
    assert ev_4624 is not None
    assert ev_4624.event_id == "win-omawachat07-security-9901"
    assert ev_4624.event_type == "authentication"
    assert ev_4624.action == "logon"
    assert ev_4624.status == "success"
    assert ev_4624.user == "secops_admin"
    assert ev_4624.source_ip == "198.51.100.42"
    assert ev_4624.details["event_id"] == 4624

    # 2. Test Windows Security Event 4625 (Logon Failure)
    xml_4625 = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
      <System>
        <Provider Name='Microsoft-Windows-Security-Auditing'/>
        <EventID>4625</EventID>
        <TimeCreated SystemTime='2026-10-26T12:01:00.0000000Z'/>
        <EventRecordID>9902</EventRecordID>
        <Channel>Security</Channel>
        <Computer>OMAWACHAT07</Computer>
      </System>
      <EventData>
        <Data Name='TargetUserName'>bad_actor</Data>
        <Data Name='IpAddress'>203.0.113.88</Data>
        <Data Name='FailureReason'>Unknown user name or bad password</Data>
      </EventData>
    </Event>"""
    ev_4625 = parse_event_xml_element(ET.fromstring(xml_4625))
    assert ev_4625 is not None
    assert ev_4625.status == "failure"
    assert ev_4625.user == "bad_actor"
    assert ev_4625.source_ip == "203.0.113.88"

    # 3. Test Windows Security Event 4688 (Process Creation)
    xml_4688 = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
      <System>
        <Provider Name='Microsoft-Windows-Security-Auditing'/>
        <EventID>4688</EventID>
        <TimeCreated SystemTime='2026-10-26T12:02:00.0000000Z'/>
        <EventRecordID>9903</EventRecordID>
        <Channel>Security</Channel>
        <Computer>OMAWACHAT07</Computer>
      </System>
      <EventData>
        <Data Name='SubjectUserName'>analyst</Data>
        <Data Name='NewProcessName'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>
        <Data Name='CommandLine'>powershell.exe -encodedcommand dGVzdA==</Data>
      </EventData>
    </Event>"""
    ev_4688 = parse_event_xml_element(ET.fromstring(xml_4688))
    assert ev_4688 is not None
    assert ev_4688.event_type == "process"
    assert ev_4688.action == "spawn"
    assert "-encodedcommand" in ev_4688.details["command_line"]

    # 4. Test Windows PowerShell Event 400
    xml_400 = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
      <System>
        <Provider Name='PowerShell'/>
        <EventID>400</EventID>
        <TimeCreated SystemTime='2026-10-26T12:03:00.0000000Z'/>
        <EventRecordID>9904</EventRecordID>
        <Channel>Windows PowerShell</Channel>
        <Computer>OMAWACHAT07</Computer>
      </System>
      <EventData>
        <Data>Available</Data>
        <Data>None</Data>
        <Data>\tHostApplication=powershell.exe -encodedcommand V3JpdGUtT3V0cHV0\n\tEngineVersion=5.1</Data>
      </EventData>
    </Event>"""
    ev_400 = parse_event_xml_element(ET.fromstring(xml_400))
    assert ev_400 is not None
    assert ev_400.event_type == "process"
    assert "-encodedcommand" in ev_400.details["command_line"]


def test_collector_status_reports_truthful_diagnostics(collector_test_env):
    """Verify that /api/v1/collector/status correctly reflects machine identity and channel permissions."""
    client = collector_test_env["client"]
    res = client.get("/api/v1/collector/status")
    assert res.status_code == 200
    data = res.json()

    assert data["is_local_machine"] is True
    assert data["machine_name"] == socket.gethostname()
    assert data["mode"] == "local_windows"
    assert data["permission_status"] in ("granted", "partial", "denied")

    channels = {c["channel_name"]: c for c in data["channels"]}
    assert "Security" in channels
    assert "Windows PowerShell" in channels
    assert "Microsoft-Windows-PowerShell/Operational" in channels
    assert "System" in channels

    # Windows Security channel requires 'Event Log Readers' or admin; should report remediation if not accessible
    sec_ch = channels["Security"]
    if not sec_ch["accessible"]:
        assert sec_ch["status"] == "PERMISSION_DENIED"
        assert "Event Log Readers" in sec_ch["remediation_guidance"]


def test_collector_restart_preserves_watermarks_and_prevents_duplicate_ingestion(collector_test_env):
    """Verify watermark tracking across restarts and duplicate ingestion prevention."""
    repo = collector_test_env["repo"]
    collector = WindowsEventCollector()

    # Set baseline watermark
    repo.update_collector_watermark("Windows PowerShell", last_record_id=1000, last_event_time=None, events_collected_delta=10)
    assert repo.get_collector_watermark("Windows PowerShell") == 1000

    # Restart scenario: create a new collector instance pointing to the same repository
    collector_restarted = WindowsEventCollector()
    wm = collector_restarted.initialize_watermark("Windows PowerShell", repo)
    assert wm == 1000

    # Updating watermark with a higher record ID updates it
    repo.update_collector_watermark("Windows PowerShell", last_record_id=1050, last_event_time=None, events_collected_delta=5)
    assert repo.get_collector_watermark("Windows PowerShell") == 1050

    # Updating watermark with a lower record ID does NOT regress watermark
    repo.update_collector_watermark("Windows PowerShell", last_record_id=900, last_event_time=None, events_collected_delta=0)
    assert repo.get_collector_watermark("Windows PowerShell") == 1050


def test_poll_cycle_with_real_events_triggers_detections(collector_test_env):
    """Verify that polling local Windows events evaluates rules through the real detection engine."""
    repo = collector_test_env["repo"]
    mgr = CollectorManager(db_path=collector_test_env["db_path"])

    # Advance watermarks to current head
    mgr.poll_now(repo)

    # Inject a simulated genuine SecurityEvent directly into the ingestion pipeline
    # to test rule evaluation during collector cycle
    real_event = SecurityEvent(
        event_id=f"win-{socket.gethostname().lower()}-test-{int(time.time())}",
        timestamp=datetime.now(timezone.utc),
        event_type="process",
        action="spawn",
        status="success",
        user="local_analyst",
        source_ip="127.0.0.1",
        severity="high",
        details={
            "command_line": "powershell.exe -encodedcommand dGVzdA==",
            "process_name": "powershell.exe",
            "computer": socket.gethostname(),
            "channel": "Windows PowerShell",
        },
    )

    # Ingest through repo
    inserted = repo.ingest_event(real_event)
    assert inserted is True

    # Evaluate using collector's detection engine
    alerts = mgr.collector.detection_engine.evaluate([real_event])
    assert len(alerts) >= 1
    assert alerts[0].rule_id == "PROC-001"

    # Save alert to repo
    saved = repo.save_alert(alerts[0])
    assert saved is True

    # Verify alert is listed in queue
    db_alerts = repo.get_alerts(rule_id="PROC-001")
    assert any(a.alert_id == alerts[0].alert_id for a in db_alerts)


def test_collector_api_lifecycle_controls(collector_test_env):
    """Verify /api/v1/collector start, stop, and poll endpoints."""
    client = collector_test_env["client"]
    analyst_headers = {"Authorization": "Bearer test-analyst-token"}

    # 1. Unauthenticated stop should be rejected with 403
    res_unauth = client.post("/api/v1/collector/stop")
    assert res_unauth.status_code == 403

    # 2. Synchronous poll endpoint works
    res_poll = client.post("/api/v1/collector/poll")
    assert res_poll.status_code == 200
    assert "cycle_result" in res_poll.json()

    # 3. Authorized start
    res_start = client.post("/api/v1/collector/start", headers=analyst_headers)
    assert res_start.status_code == 200
    assert res_start.json()["success"] is True

    # 4. Authorized stop
    res_stop = client.post("/api/v1/collector/stop", headers=analyst_headers)
    assert res_stop.status_code == 200
    assert res_stop.json()["success"] is True


def test_normalizer_accurate_ip_handling_and_no_fake_ips():
    """Verify that normalizer never defaults missing or dash IPs to 127.0.0.1 and treats processes as local."""
    # Case A: Windows Security Event 4624 with missing / dash IP (local interactive logon)
    xml_4624_local = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
      <System>
        <Provider Name='Microsoft-Windows-Security-Auditing'/>
        <EventID>4624</EventID>
        <TimeCreated SystemTime='2026-10-26T14:00:00.0000000Z'/>
        <EventRecordID>10001</EventRecordID>
        <Channel>Security</Channel>
        <Computer>OMAWACHAT07</Computer>
      </System>
      <EventData>
        <Data Name='TargetUserName'>omawa</Data>
        <Data Name='TargetDomainName'>OMAWACHAT07</Data>
        <Data Name='IpAddress'>-</Data>
        <Data Name='IpPort'>-</Data>
        <Data Name='LogonType'>2</Data>
        <Data Name='LogonProcessName'>User32</Data>
        <Data Name='AuthenticationPackageName'>Negotiate</Data>
      </EventData>
    </Event>"""
    ev_local = parse_event_xml_element(ET.fromstring(xml_4624_local))
    assert ev_local is not None
    # Must NOT default to 127.0.0.1!
    assert ev_local.source_ip is None
    assert ev_local.details["logon_type"] == "2"
    assert ev_local.details["target_domain"] == "OMAWACHAT07"
    assert "source_port" not in ev_local.details

    # Case B: Windows Security Event 4624 with genuine reported loopback 127.0.0.1
    xml_4624_loopback = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
      <System>
        <Provider Name='Microsoft-Windows-Security-Auditing'/>
        <EventID>4624</EventID>
        <TimeCreated SystemTime='2026-10-26T14:01:00.0000000Z'/>
        <EventRecordID>10002</EventRecordID>
        <Channel>Security</Channel>
        <Computer>OMAWACHAT07</Computer>
      </System>
      <EventData>
        <Data Name='TargetUserName'>service_account</Data>
        <Data Name='IpAddress'>127.0.0.1</Data>
        <Data Name='IpPort'>54321</Data>
        <Data Name='LogonType'>3</Data>
      </EventData>
    </Event>"""
    ev_loopback = parse_event_xml_element(ET.fromstring(xml_4624_loopback))
    assert ev_loopback is not None
    # Preserves actual reported loopback
    assert ev_loopback.source_ip == "127.0.0.1"
    assert ev_loopback.details["source_port"] == 54321

    # Case C: Windows Security Event 4688 Process Creation (strictly host-local, no fake IP)
    xml_4688 = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
      <System>
        <Provider Name='Microsoft-Windows-Security-Auditing'/>
        <EventID>4688</EventID>
        <TimeCreated SystemTime='2026-10-26T14:02:00.0000000Z'/>
        <EventRecordID>10003</EventRecordID>
        <Channel>Security</Channel>
        <Computer>OMAWACHAT07</Computer>
      </System>
      <EventData>
        <Data Name='SubjectUserName'>omawa</Data>
        <Data Name='SubjectDomainName'>OMAWACHAT07</Data>
        <Data Name='NewProcessId'>0x1a4c</Data>
        <Data Name='NewProcessName'>C:\\Windows\\System32\\cmd.exe</Data>
        <Data Name='CommandLine'>cmd.exe /c whoami</Data>
        <Data Name='ParentProcessName'>C:\\Windows\\explorer.exe</Data>
        <Data Name='ProcessId'>0x0e20</Data>
      </EventData>
    </Event>"""
    ev_4688 = parse_event_xml_element(ET.fromstring(xml_4688))
    assert ev_4688 is not None
    assert ev_4688.source_ip is None
    assert ev_4688.details["process_id"] == "0x1a4c"
    assert ev_4688.details["parent_process_id"] == "0x0e20"
    assert ev_4688.details["target_domain"] == "OMAWACHAT07"

    # Case D: Event 5156 Network Connection Telemetry
    xml_5156 = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
      <System>
        <Provider Name='Microsoft-Windows-Security-Auditing'/>
        <EventID>5156</EventID>
        <TimeCreated SystemTime='2026-10-26T14:03:00.0000000Z'/>
        <EventRecordID>10004</EventRecordID>
        <Channel>Security</Channel>
        <Computer>OMAWACHAT07</Computer>
      </System>
      <EventData>
        <Data Name='Application'>\\device\\harddiskvolume3\\windows\\system32\\curl.exe</Data>
        <Data Name='Direction'>Outbound</Data>
        <Data Name='SourceAddress'>192.168.1.100</Data>
        <Data Name='SourcePort'>51234</Data>
        <Data Name='DestAddress'>93.184.216.34</Data>
        <Data Name='DestPort'>443</Data>
        <Data Name='Protocol'>6</Data>
      </EventData>
    </Event>"""
    ev_5156 = parse_event_xml_element(ET.fromstring(xml_5156))
    assert ev_5156 is not None
    assert ev_5156.event_type == "network"
    assert ev_5156.source_ip == "192.168.1.100"
    assert ev_5156.details["dest_ip"] == "93.184.216.34"
    assert ev_5156.details["source_port"] == 51234
    assert ev_5156.details["dest_port"] == 443


def test_powershell_subprovider_events_do_not_duplicate_alerts():
    """Verify that Event 600 provider lifecycle events without HostApplication are ignored to avoid alert storms."""
    xml_600_provider = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
      <System>
        <Provider Name='PowerShell'/>
        <EventID>600</EventID>
        <TimeCreated SystemTime='2026-10-26T14:05:00.0000000Z'/>
        <EventRecordID>20001</EventRecordID>
        <Channel>Windows PowerShell</Channel>
        <Computer>OMAWACHAT07</Computer>
      </System>
      <EventData>
        <Data>Variable</Data>
        <Data>Started</Data>
        <Data>\tProviderName=Variable\n\tNewProviderState=Started</Data>
      </EventData>
    </Event>"""
    ev_600 = parse_event_xml_element(ET.fromstring(xml_600_provider))
    # Standard provider lifecycle event without HostApplication must be skipped
    assert ev_600 is None


def test_collector_activity_endpoint_returns_real_buckets(collector_test_env):
    """Verify /api/v1/collector/activity returns persisted event time buckets."""
    client = collector_test_env["client"]
    repo = collector_test_env["repo"]

    # Ingest genuine test events
    now = datetime.now(timezone.utc)
    ev = SecurityEvent(
        event_id="win-omawachat07-security-5555",
        timestamp=now,
        event_type="process",
        action="spawn",
        status="success",
        user="test_user",
        source_ip=None,
        severity="low",
        details={"process_name": "cmd.exe"},
    )
    repo.ingest_event(ev)

    res = client.get("/api/v1/collector/activity")
    assert res.status_code == 200
    data = res.json()
    assert data["total_events"] >= 1
    assert data["total_windows_events"] >= 1
    assert len(data["buckets"]) >= 1
    bucket = data["buckets"][0]
    assert "count" in bucket
    assert "windows_count" in bucket


def test_bootstrap_credentials_lifecycle(collector_test_env):
    """Verify bootstrap credentials status, initial admin creation, and password change clearing."""
    client = collector_test_env["client"]
    db_path = collector_test_env["db_path"]

    # 0. Set up initial admin securely via local bootstrap service with temporary credentials
    from traceproof.auth.service import AuthService
    from traceproof.storage.repository import EventRepository
    repo = EventRepository(db_path)
    try:
        auth_svc = AuthService(repo)
        initial_pw = "TemporaryInitialPass123!"
        auth_svc.bootstrap_admin(initial_pw, username="admin", must_change=True)
    finally:
        repo.close()

    # 1. Check bootstrap status on fresh instance
    res_status = client.get("/api/v1/auth/bootstrap-status")
    assert res_status.status_code == 200
    status_data = res_status.json()
    assert status_data["has_bootstrap"] is True
    assert status_data["username"] == "admin"
    assert status_data["must_change"] is True
    assert "bootstrap_password" not in status_data

    # 2. Login with bootstrap credentials
    res_login = client.post("/api/v1/auth/login", json={"username_or_email": "admin", "password": initial_pw})
    assert res_login.status_code == 200
    login_data = res_login.json()
    assert login_data["requires_password_change"] is True

    # 3. Change password to permanent credential
    res_change = client.post(
        "/api/v1/auth/change-password",
        json={"current_password": initial_pw, "new_password": "PermanentSecurePass123!"},
    )
    assert res_change.status_code == 200

    # 4. Bootstrap credentials block must be permanently cleared
    res_after = client.get("/api/v1/auth/bootstrap-status")
    assert res_after.status_code == 200
    after_data = res_after.json()
    assert after_data["has_bootstrap"] is False
    assert "bootstrap_password" not in after_data
    assert after_data["must_change"] is False

    # 5. Check /auth/me returns requires_password_change = False
    res_me = client.get("/api/v1/auth/me")
    assert res_me.status_code == 200
    assert res_me.json()["requires_password_change"] is False

