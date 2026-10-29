"""Unit tests verifying WindowsEventNormalizer parsing for newly added Windows Event IDs."""

import xml.etree.ElementTree as ET
import pytest

from traceproof.collector.normalizer import parse_event_xml_element


def _build_event_xml(channel: str, event_id: int, record_id: int, data_dict: dict) -> ET.Element:
    data_elements = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data_dict.items())
    xml_str = f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System>
            <Provider Name="Microsoft-Windows-Security-Auditing"/>
            <EventID>{event_id}</EventID>
            <EventRecordID>{record_id}</EventRecordID>
            <Channel>{channel}</Channel>
            <Computer>CORP-SEC-01</Computer>
            <TimeCreated SystemTime="2026-10-29T12:00:00.000000Z"/>
        </System>
        <EventData>
            {data_elements}
        </EventData>
    </Event>"""
    return ET.fromstring(xml_str)


def test_normalizer_parses_4720_account_created():
    xml_el = _build_event_xml(
        "Security", 4720, 101,
        {"TargetUserName": "new_admin", "SubjectUserName": "provisioner", "TargetSid": "S-1-5-21-123"}
    )
    event = parse_event_xml_element(xml_el)
    assert event is not None
    assert event.event_type == "account"
    assert event.action == "created"
    assert event.details["target_user_name"] == "new_admin"
    assert event.details["subject_user_name"] == "provisioner"


def test_normalizer_parses_4732_group_addition():
    xml_el = _build_event_xml(
        "Security", 4732, 102,
        {"TargetUserName": "Administrators", "MemberName": "attacker", "SubjectUserName": "operator"}
    )
    event = parse_event_xml_element(xml_el)
    assert event is not None
    assert event.event_type == "group"
    assert event.action == "member_added"
    assert event.details["group_name"] == "Administrators"
    assert event.details["member_name"] == "attacker"


def test_normalizer_parses_4698_scheduled_task():
    xml_el = _build_event_xml(
        "Security", 4698, 103,
        {"TaskName": "\\MaliciousTask", "TaskContent": "<Command>powershell.exe</Command>", "SubjectUserName": "analyst"}
    )
    event = parse_event_xml_element(xml_el)
    assert event is not None
    assert event.event_type == "task"
    assert event.action == "created"
    assert event.details["task_name"] == "\\MaliciousTask"


def test_normalizer_parses_1102_log_cleared():
    xml_el = _build_event_xml(
        "Security", 1102, 104,
        {"SubjectUserName": "evil_admin"}
    )
    event = parse_event_xml_element(xml_el)
    assert event is not None
    assert event.event_type == "audit_log"
    assert event.action == "cleared"
    assert event.severity == "high"


def test_normalizer_parses_4719_policy_change():
    xml_el = _build_event_xml(
        "Security", 4719, 105,
        {"SubjectUserName": "operator", "CategoryId": "%%8272", "AuditPolicyChanges": "Success removed"}
    )
    event = parse_event_xml_element(xml_el)
    assert event is not None
    assert event.event_type == "audit_policy"
    assert event.action == "modified"


def test_normalizer_parses_4672_special_privilege():
    xml_el = _build_event_xml(
        "Security", 4672, 106,
        {"SubjectUserName": "compromised", "PrivilegeList": "SeDebugPrivilege\nSeTcbPrivilege"}
    )
    event = parse_event_xml_element(xml_el)
    assert event is not None
    assert event.event_type == "privilege"
    assert event.action == "special_logon"
    assert "SeDebugPrivilege" in event.details["privilege_list"]
