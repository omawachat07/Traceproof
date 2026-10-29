"""Windows Event Log normalizer for TraceProof security event schema."""

from datetime import datetime, timezone
import os
import re
from typing import Any, Dict, Optional
import xml.etree.ElementTree as ET

from traceproof.models.event import SecurityEvent
from traceproof.parser.event_parser import normalize_timestamp

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _clean_ip(raw_ip: Optional[str]) -> Optional[str]:
    """Clean and validate raw IP address string.
    
    Returns None if missing, '-', empty, or explicitly unknown.
    Preserves actual reported loopback ('127.0.0.1', '::1') or routable addresses.
    """
    if not raw_ip:
        return None
    val = raw_ip.strip()
    if val in ("-", "", "None", "unknown", "Unknown"):
        return None
    return val


def _clean_port(raw_port: Optional[str]) -> Optional[int]:
    """Extract port integer if valid and positive."""
    if not raw_port:
        return None
    val = raw_port.strip()
    if val in ("-", "", "0", "None"):
        return None
    try:
        p = int(val)
        return p if 0 < p <= 65535 else None
    except ValueError:
        return None


def parse_event_xml_element(xml_element: ET.Element) -> Optional[SecurityEvent]:
    """Normalize a parsed Windows Event XML element into a TraceProof SecurityEvent."""
    system_node = xml_element.find("e:System", NS)
    if system_node is None:
        return None

    event_id_node = system_node.find("e:EventID", NS)
    if event_id_node is None or not event_id_node.text:
        return None
    try:
        event_id_num = int(event_id_node.text.strip())
    except ValueError:
        return None

    time_created_node = system_node.find("e:TimeCreated", NS)
    raw_time = time_created_node.attrib.get("SystemTime") if time_created_node is not None else None
    if not raw_time:
        event_time = datetime.now(timezone.utc)
    else:
        try:
            # Strip sub-microsecond precision (>6 digits) before 'Z' if present
            cleaned_time = re.sub(r"(\.\d{6})\d+Z$", r"\1Z", raw_time)
            event_time = normalize_timestamp(cleaned_time)
        except Exception:
            event_time = datetime.now(timezone.utc)

    computer_node = system_node.find("e:Computer", NS)
    computer_name = computer_node.text.strip() if computer_node is not None and computer_node.text else "localhost"

    channel_node = system_node.find("e:Channel", NS)
    channel = channel_node.text.strip() if channel_node is not None and channel_node.text else "Security"

    record_id_node = system_node.find("e:EventRecordID", NS)
    record_id = int(record_id_node.text.strip()) if record_id_node is not None and record_id_node.text else 0

    # Extract EventData
    event_data_dict: Dict[str, str] = {}
    event_data_node = xml_element.find("e:EventData", NS)
    if event_data_node is not None:
        for idx, data_node in enumerate(event_data_node.findall("e:Data", NS)):
            name = data_node.attrib.get("Name")
            val = (data_node.text or "").strip()
            if name:
                event_data_dict[name] = val
            else:
                event_data_dict[f"Data_{idx}"] = val
                # Check for multi-line Key=Value blocks in un-named Data elements (common in PowerShell 400/600)
                if "\n" in val and "=" in val:
                    for line in val.splitlines():
                        if "=" in line:
                            k, v = line.split("=", 1)
                            event_data_dict[k.strip()] = v.strip()

    # Generate deterministic, unique event ID: win-<computer>-<channel>-<record_id>
    clean_channel = channel.lower().replace("/", "-").replace(" ", "-")
    tp_event_id = f"win-{computer_name.lower()}-{clean_channel}-{record_id}"

    # Normalization mappings based on Channel & Event ID
    # -------------------------------------------------------------
    # 1. Windows Security Log: Event 4624 (Logon Success)
    if event_id_num == 4624:
        user = event_data_dict.get("TargetUserName") or event_data_dict.get("SubjectUserName") or "unknown"
        ip_addr = _clean_ip(event_data_dict.get("IpAddress"))
        port = _clean_port(event_data_dict.get("IpPort"))

        details: Dict[str, Any] = {
            "channel": channel,
            "event_id": 4624,
            "record_id": record_id,
            "computer": computer_name,
            "logon_type": event_data_dict.get("LogonType", ""),
            "workstation_name": event_data_dict.get("WorkstationName", ""),
            "target_domain": event_data_dict.get("TargetDomainName", ""),
            "logon_process_name": event_data_dict.get("LogonProcessName", ""),
            "authentication_package": event_data_dict.get("AuthenticationPackageName", ""),
        }
        if port is not None:
            details["source_port"] = port

        return SecurityEvent(
            event_id=tp_event_id,
            timestamp=event_time,
            event_type="authentication",
            action="logon",
            status="success",
            user=user,
            source_ip=ip_addr,
            severity="low",
            details=details,
            raw_event=event_data_dict,
        )

    # 2. Windows Security Log: Event 4625 (Logon Failure)
    if event_id_num == 4625:
        user = event_data_dict.get("TargetUserName") or event_data_dict.get("SubjectUserName") or "unknown"
        ip_addr = _clean_ip(event_data_dict.get("IpAddress"))
        port = _clean_port(event_data_dict.get("IpPort"))

        details = {
            "channel": channel,
            "event_id": 4625,
            "record_id": record_id,
            "computer": computer_name,
            "failure_status": event_data_dict.get("Status", ""),
            "sub_status": event_data_dict.get("SubStatus", ""),
            "failure_reason": event_data_dict.get("FailureReason", ""),
            "logon_type": event_data_dict.get("LogonType", ""),
            "workstation_name": event_data_dict.get("WorkstationName", ""),
            "target_domain": event_data_dict.get("TargetDomainName", ""),
        }
        if port is not None:
            details["source_port"] = port

        return SecurityEvent(
            event_id=tp_event_id,
            timestamp=event_time,
            event_type="authentication",
            action="logon",
            status="failure",
            user=user,
            source_ip=ip_addr,
            severity="medium",
            details=details,
            raw_event=event_data_dict,
        )

    # 3. Windows Security Log: Event 4688 (Process Creation)
    if event_id_num == 4688:
        user = (
            event_data_dict.get("SubjectUserName")
            or event_data_dict.get("TargetUserName")
            or os.environ.get("USERNAME", "SYSTEM")
        )
        proc_name = event_data_dict.get("NewProcessName") or ""
        cmd_line = event_data_dict.get("CommandLine") or proc_name
        parent_proc = event_data_dict.get("ParentProcessName") or ""
        proc_id = event_data_dict.get("NewProcessId") or ""
        parent_proc_id = event_data_dict.get("ProcessId") or ""

        return SecurityEvent(
            event_id=tp_event_id,
            timestamp=event_time,
            event_type="process",
            action="spawn",
            status="success",
            user=user,
            source_ip=None,  # Local host execution - no fake IP
            severity="low",
            details={
                "channel": channel,
                "event_id": 4688,
                "record_id": record_id,
                "computer": computer_name,
                "process_name": proc_name,
                "command_line": cmd_line,
                "process_id": proc_id,
                "parent_process_name": parent_proc,
                "parent_process_id": parent_proc_id,
                "target_domain": event_data_dict.get("SubjectDomainName") or event_data_dict.get("TargetDomainName", ""),
            },
            raw_event=event_data_dict,
        )

    # 4. Windows PowerShell Engine Log: Event 400 & 600
    if channel.lower() == "windows powershell" and event_id_num in (400, 600):
        # Ignore sub-provider lifecycle events (Event 600) to prevent duplicate process triggers
        # Unless it contains an actual HostApplication distinct from basic provider starts
        host_app = event_data_dict.get("HostApplication") or event_data_dict.get("CommandLine") or ""
        if not host_app:
            return None

        # If it's an Event 600 without a HostApplication or standard provider lifecycle, skip
        if event_id_num == 600 and "ProviderName" in event_data_dict and not event_data_dict.get("HostApplication"):
            return None

        pid = (
            event_data_dict.get("Execution ProcessID")
            or event_data_dict.get("ProcessId")
            or event_data_dict.get("HostId")
            or ""
        )
        user = (
            event_data_dict.get("UserId")
            or event_data_dict.get("SubjectUserName")
            or os.environ.get("USERNAME", "local_user")
        )

        return SecurityEvent(
            event_id=tp_event_id,
            timestamp=event_time,
            event_type="process",
            action="spawn",
            status="success",
            user=user,
            source_ip=None,  # Local host execution - no fake IP
            severity="low",
            details={
                "channel": channel,
                "event_id": event_id_num,
                "record_id": record_id,
                "computer": computer_name,
                "process_name": "powershell.exe",
                "command_line": host_app,
                "process_id": pid,
                "engine_version": event_data_dict.get("EngineVersion", ""),
            },
            raw_event=event_data_dict,
        )

    # 5. PowerShell Operational Log: Event 4104 (ScriptBlock Logging)
    if "powershell" in channel.lower() and event_id_num == 4104:
        script_text = event_data_dict.get("ScriptBlockText") or ""
        if not script_text.strip():
            return None

        # Truncate extremely long script blocks in details to 4000 chars for clean display
        cmd_snippet = script_text[:4000]
        pid = event_data_dict.get("Execution ProcessID") or event_data_dict.get("ProcessId") or ""
        user = event_data_dict.get("UserId") or os.environ.get("USERNAME", "local_user")

        return SecurityEvent(
            event_id=tp_event_id,
            timestamp=event_time,
            event_type="process",
            action="exec",
            status="success",
            user=user,
            source_ip=None,  # Local script block execution - no fake IP
            severity="low",
            details={
                "channel": channel,
                "event_id": 4104,
                "record_id": record_id,
                "computer": computer_name,
                "process_name": "powershell.exe",
                "command_line": cmd_snippet,
                "process_id": pid,
            },
            raw_event={"record_id": record_id, "script_length": len(script_text)},
        )

    # 6. Windows Filtering Platform: Event 5156 (Permitted Network Connection)
    if event_id_num == 5156:
        src_ip = _clean_ip(event_data_dict.get("SourceAddress"))
        dest_ip = _clean_ip(event_data_dict.get("DestAddress"))
        src_port = _clean_port(event_data_dict.get("SourcePort"))
        dest_port = _clean_port(event_data_dict.get("DestPort"))
        app = event_data_dict.get("Application") or ""
        direction = event_data_dict.get("Direction") or ""
        protocol = event_data_dict.get("Protocol") or ""

        return SecurityEvent(
            event_id=tp_event_id,
            timestamp=event_time,
            event_type="network",
            action="connection",
            status="success",
            user=os.environ.get("USERNAME", "SYSTEM"),
            source_ip=src_ip,
            severity="low",
            details={
                "channel": channel,
                "event_id": 5156,
                "record_id": record_id,
                "computer": computer_name,
                "process_name": app,
                "direction": direction,
                "source_port": src_port,
                "dest_ip": dest_ip,
                "dest_port": dest_port,
                "protocol": protocol,
            },
            raw_event=event_data_dict,
        )

    # 7. Windows System Log: Event 7045 (New Service Installation)
    if event_id_num == 7045:
        service_name = event_data_dict.get("ServiceName") or ""
        image_path = event_data_dict.get("ImagePath") or ""

        return SecurityEvent(
            event_id=tp_event_id,
            timestamp=event_time,
            event_type="process",
            action="service_installed",
            status="success",
            user="SYSTEM",
            source_ip=None,  # Local service installation - no fake IP
            severity="medium",
            details={
                "channel": channel,
                "event_id": 7045,
                "record_id": record_id,
                "computer": computer_name,
                "service_name": service_name,
                "process_name": service_name,
                "command_line": image_path,
                "service_type": event_data_dict.get("ServiceType", ""),
                "start_type": event_data_dict.get("StartType", ""),
            },
            raw_event=event_data_dict,
        )

    # 8. Windows Security Log: Event 4720 (User Account Created)
    if event_id_num == 4720:
        target_user = event_data_dict.get("TargetUserName") or "unknown"
        subject_user = event_data_dict.get("SubjectUserName") or os.environ.get("USERNAME", "SYSTEM")
        target_sid = event_data_dict.get("TargetSid") or ""
        subject_domain = event_data_dict.get("SubjectDomainName") or ""

        return SecurityEvent(
            event_id=tp_event_id,
            timestamp=event_time,
            event_type="account",
            action="created",
            status="success",
            user=subject_user,
            source_ip=None,
            severity="medium",
            details={
                "channel": channel,
                "event_id": 4720,
                "record_id": record_id,
                "computer": computer_name,
                "target_user_name": target_user,
                "target_sid": target_sid,
                "subject_user_name": subject_user,
                "subject_domain_name": subject_domain,
            },
            raw_event=event_data_dict,
        )

    # 9. Windows Security Log: Event 4732 & 4728 (Member Added to Security Group)
    if event_id_num in (4732, 4728):
        target_group = event_data_dict.get("TargetUserName") or "unknown"
        member_name = event_data_dict.get("MemberName") or event_data_dict.get("MemberSid") or "unknown"
        subject_user = event_data_dict.get("SubjectUserName") or os.environ.get("USERNAME", "SYSTEM")

        return SecurityEvent(
            event_id=tp_event_id,
            timestamp=event_time,
            event_type="group",
            action="member_added",
            status="success",
            user=subject_user,
            source_ip=None,
            severity="high",
            details={
                "channel": channel,
                "event_id": event_id_num,
                "record_id": record_id,
                "computer": computer_name,
                "target_group_name": target_group,
                "group_name": target_group,
                "member_name": member_name,
                "member_sid": event_data_dict.get("MemberSid", ""),
                "subject_user_name": subject_user,
            },
            raw_event=event_data_dict,
        )

    # 10. Windows Security Log: Event 4698 (Scheduled Task Created)
    if event_id_num == 4698:
        task_name = event_data_dict.get("TaskName") or "unknown"
        task_content = event_data_dict.get("TaskContent") or ""
        subject_user = event_data_dict.get("SubjectUserName") or os.environ.get("USERNAME", "SYSTEM")

        return SecurityEvent(
            event_id=tp_event_id,
            timestamp=event_time,
            event_type="task",
            action="created",
            status="success",
            user=subject_user,
            source_ip=None,
            severity="medium",
            details={
                "channel": channel,
                "event_id": 4698,
                "record_id": record_id,
                "computer": computer_name,
                "task_name": task_name,
                "task_content": task_content,
                "command_line": task_content,
                "subject_user_name": subject_user,
            },
            raw_event=event_data_dict,
        )

    # 11. Audit Log Cleared: Event 1102 (Security) & Event 104 (System)
    if event_id_num in (1102, 104):
        subject_user = (
            event_data_dict.get("SubjectUserName")
            or event_data_dict.get("UserData", {}).get("LogFileCleared", {}).get("SubjectUserName")
            or os.environ.get("USERNAME", "SYSTEM")
        )

        return SecurityEvent(
            event_id=tp_event_id,
            timestamp=event_time,
            event_type="audit_log",
            action="cleared",
            status="success",
            user=subject_user,
            source_ip=None,
            severity="high",
            details={
                "channel": channel,
                "event_id": event_id_num,
                "record_id": record_id,
                "computer": computer_name,
                "subject_user_name": subject_user,
                "backup_path": event_data_dict.get("BackupPath", ""),
            },
            raw_event=event_data_dict,
        )

    # 12. Windows Security Log: Event 4719 (System Audit Policy Changed)
    if event_id_num == 4719:
        subject_user = event_data_dict.get("SubjectUserName") or os.environ.get("USERNAME", "SYSTEM")
        cat_id = event_data_dict.get("CategoryId") or ""
        subcat_id = event_data_dict.get("SubcategoryId") or ""
        audit_change = event_data_dict.get("AuditPolicyChanges") or ""

        return SecurityEvent(
            event_id=tp_event_id,
            timestamp=event_time,
            event_type="audit_policy",
            action="modified",
            status="success",
            user=subject_user,
            source_ip=None,
            severity="high",
            details={
                "channel": channel,
                "event_id": 4719,
                "record_id": record_id,
                "computer": computer_name,
                "subject_user_name": subject_user,
                "category_id": cat_id,
                "subcategory_id": subcat_id,
                "audit_policy_changes": audit_change,
            },
            raw_event=event_data_dict,
        )

    # 13. Windows Security Log: Event 4672 (Special Privileges Assigned)
    if event_id_num == 4672:
        subject_user = event_data_dict.get("SubjectUserName") or "unknown"
        priv_list = event_data_dict.get("PrivilegeList") or ""

        return SecurityEvent(
            event_id=tp_event_id,
            timestamp=event_time,
            event_type="privilege",
            action="special_logon",
            status="success",
            user=subject_user,
            source_ip=None,
            severity="medium",
            details={
                "channel": channel,
                "event_id": 4672,
                "record_id": record_id,
                "computer": computer_name,
                "subject_user_name": subject_user,
                "privilege_list": priv_list,
            },
            raw_event=event_data_dict,
        )

    # Unmapped informational/background system events ignored
    return None
