"""Genuine Windows Event Log Collector for TraceProof Local Monitoring."""

from dataclasses import dataclass
from datetime import datetime, timezone
import platform
import socket
import subprocess
from typing import Any, Dict, List, Optional, Tuple
import xml.etree.ElementTree as ET

from traceproof.collector.normalizer import parse_event_xml_element
from traceproof.detections.engine import DetectionEngine
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent
from traceproof.storage.repository import EventRepository

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


@dataclass
class ChannelSpec:
    """Specification of a monitored Windows event channel."""

    channel_name: str
    display_name: str
    filter_expr: str
    event_ids: List[str]
    description: str
    remediation_guidance: Optional[str] = None
    remediation_available: bool = False
    remediation_action_id: Optional[str] = None


WINDOWS_CHANNELS: List[ChannelSpec] = [
    ChannelSpec(
        channel_name="Security",
        display_name="Windows Security Audit Log",
        filter_expr="EventID=4624 or EventID=4625 or EventID=4688 or EventID=5156 or EventID=4720 or EventID=4732 or EventID=4728 or EventID=4698 or EventID=1102 or EventID=4719 or EventID=4672",
        event_ids=["4624", "4625", "4688", "5156", "4720", "4732", "4728", "4698", "1102", "4719", "4672"],
        description="Audits logons (4624/4625), process creations (4688), network traffic (5156), account creation (4720), group membership (4732/4728), scheduled tasks (4698), log clearing (1102), audit policy change (4719), and special privileges (4672).",
        remediation_guidance=(
            "Access to the Windows Security event log requires membership in the 'Event Log Readers' "
            "local group or administrative privileges. To grant least-privilege read access without running "
            "FastAPI as administrator, use the 'Configure Access' action or run in an elevated PowerShell prompt: "
            "net localgroup \"Event Log Readers\" $env:USERNAME /add, then sign out and back in."
        ),
        remediation_available=True,
        remediation_action_id="grant_event_log_readers",
    ),
    ChannelSpec(
        channel_name="Windows PowerShell",
        display_name="Windows PowerShell Engine Log",
        filter_expr="EventID=400",
        event_ids=["400"],
        description="Captures PowerShell execution start lifecycles, host applications, and command lines.",
        remediation_guidance=None,
        remediation_available=False,
    ),
    ChannelSpec(
        channel_name="Microsoft-Windows-PowerShell/Operational",
        display_name="PowerShell Operational Log",
        filter_expr="EventID=4104",
        event_ids=["4104"],
        description="Captures detailed script block text and pipeline command executions.",
        remediation_guidance=None,
        remediation_available=False,
    ),
    ChannelSpec(
        channel_name="System",
        display_name="Windows System Log",
        filter_expr="EventID=7045 or EventID=104",
        event_ids=["7045", "104"],
        description="Monitors Windows service installations (7045) and system log clearing (104).",
        remediation_guidance=None,
        remediation_available=False,
    ),
]


class WindowsEventCollector:
    """Continuous local security event collector for genuine Windows operating system telemetry."""

    def __init__(self, machine_name: Optional[str] = None):
        self.machine_name = machine_name or socket.gethostname()
        self.os_type = platform.system()
        self.is_windows = self.os_type.lower() == "windows"
        self.detection_engine = DetectionEngine()

        # Channel health cache: channel_name -> {status, accessible, error, last_record_id}
        self._channel_health: Dict[str, Dict[str, Any]] = {}
        self.events_collected_total: int = 0
        self.alerts_generated_total: int = 0
        self.last_poll_timestamp: Optional[str] = None
        self.last_event_timestamp: Optional[str] = None

    def probe_channel(self, channel_name: str) -> Dict[str, Any]:
        """Verify whether a Windows Event Log channel is accessible with current user permissions."""
        if not self.is_windows:
            return {
                "accessible": False,
                "status": "NON_WINDOWS_OS",
                "error": f"Operating system '{self.os_type}' is not Windows.",
            }

        cmd = ["wevtutil", "qe", channel_name, "/c:1", "/rd:true", "/f:RenderedXml"]
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                errors="replace",
                check=False,
                timeout=5,
            )
            if result.returncode == 0:
                has_records = bool(result.stdout.strip())
                return {
                    "accessible": True,
                    "status": "HEALTHY" if has_records else "NO_EVENTS",
                    "error": None,
                }

            err = result.stderr.strip() or result.stdout.strip()
            err_lower = err.lower()
            if "access is denied" in err_lower or "access denied" in err_lower:
                return {
                    "accessible": False,
                    "status": "PERMISSION_DENIED",
                    "error": "Access is denied (requires 'Event Log Readers' group or administrator privileges).",
                }
            if "not be found" in err_lower or "cannot find" in err_lower:
                return {
                    "accessible": False,
                    "status": "NOT_INSTALLED",
                    "error": f"Channel '{channel_name}' is not registered on this system.",
                }
            if "disabled" in err_lower:
                return {
                    "accessible": False,
                    "status": "DISABLED",
                    "error": f"Channel '{channel_name}' is currently disabled in Windows configuration.",
                }
            return {
                "accessible": False,
                "status": "ERROR",
                "error": err or "Failed to query event log.",
            }
        except subprocess.TimeoutExpired:
            return {
                "accessible": False,
                "status": "TIMEOUT",
                "error": "Query to Windows Event Log service timed out.",
            }
        except Exception as ex:
            return {
                "accessible": False,
                "status": "EXCEPTION",
                "error": str(ex),
            }

    def check_channels(self) -> Dict[str, Dict[str, Any]]:
        """Probe and return the accessibility status of all monitored Windows channels."""
        res: Dict[str, Dict[str, Any]] = {}
        for spec in WINDOWS_CHANNELS:
            probe = self.probe_channel(spec.channel_name)
            self._channel_health[spec.channel_name] = probe
            res[spec.channel_name] = probe
        return res

    def initialize_watermark(self, channel_name: str, repo: EventRepository) -> int:
        """Get or initialize the EventRecordID watermark for a channel."""
        existing = repo.get_collector_watermark(channel_name)
        if existing is not None:
            return existing

        # If initializing for the first time, establish baseline from latest event record ID
        baseline_record_id = 0
        if self.is_windows:
            cmd = ["wevtutil", "qe", channel_name, "/c:1", "/rd:true", "/f:RenderedXml"]
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, errors="replace", check=False, timeout=5)
                if res.returncode == 0 and res.stdout.strip():
                    root = ET.fromstring(res.stdout.strip())
                    rec_node = root.find("e:System/e:EventRecordID", NS)
                    if rec_node is not None and rec_node.text:
                        baseline_record_id = int(rec_node.text.strip())
            except Exception:
                pass

        repo.update_collector_watermark(channel_name, baseline_record_id, None, 0)
        return baseline_record_id

    def collect_channel_events(
        self,
        spec: ChannelSpec,
        last_record_id: int,
        batch_size: int = 50,
    ) -> Tuple[List[SecurityEvent], int]:
        """Query genuine Windows events with EventRecordID > last_record_id."""
        if not self.is_windows:
            return [], last_record_id

        # Query events newer than the last watermark
        xpath = f"*[System[({spec.filter_expr}) and EventRecordID > {last_record_id}]]"
        cmd = ["wevtutil", "qe", spec.channel_name, f"/q:{xpath}", f"/c:{batch_size}", "/f:RenderedXml"]

        try:
            res = subprocess.run(cmd, capture_output=True, text=True, errors="replace", check=False, timeout=8)
            if res.returncode != 0:
                err = res.stderr.strip() or res.stdout.strip()
                self._channel_health[spec.channel_name] = {
                    "accessible": False,
                    "status": "PERMISSION_DENIED" if "access is denied" in err.lower() else "ERROR",
                    "error": err,
                }
                return [], last_record_id

            output = res.stdout.strip()
            if not output:
                return [], last_record_id

            # Parse returned event elements
            xml_envelope = f"<Events>{output}</Events>"
            root = ET.fromstring(xml_envelope)

            normalized_events: List[SecurityEvent] = []
            max_seen_rec_id = last_record_id

            for ev_node in root.findall("e:Event", NS):
                rec_node = ev_node.find("e:System/e:EventRecordID", NS)
                if rec_node is not None and rec_node.text:
                    try:
                        cur_rec_id = int(rec_node.text.strip())
                        if cur_rec_id > max_seen_rec_id:
                            max_seen_rec_id = cur_rec_id
                    except ValueError:
                        pass

                parsed_ev = parse_event_xml_element(ev_node)
                if parsed_ev is not None:
                    normalized_events.append(parsed_ev)

            self._channel_health[spec.channel_name] = {
                "accessible": True,
                "status": "HEALTHY",
                "error": None,
                "last_record_id": max_seen_rec_id,
            }
            return normalized_events, max_seen_rec_id

        except Exception as ex:
            self._channel_health[spec.channel_name] = {
                "accessible": False,
                "status": "EXCEPTION",
                "error": str(ex),
            }
            return [], last_record_id

    def poll_cycle(self, repo: EventRepository) -> Dict[str, Any]:
        """Execute one complete synchronous collection and detection cycle."""
        self.last_poll_timestamp = datetime.now(timezone.utc).isoformat()
        cycle_events_count = 0
        cycle_alerts_count = 0

        for spec in WINDOWS_CHANNELS:
            # Check or initialize watermark
            current_watermark = self.initialize_watermark(spec.channel_name, repo)

            # Collect new events
            events, new_watermark = self.collect_channel_events(spec, current_watermark)

            if events:
                cycle_events_count += len(events)
                last_time_str = events[-1].timestamp.isoformat()
                self.last_event_timestamp = last_time_str

                # 1. Ingest events into repository (idempotent, tracking new inserts)
                newly_inserted: List[SecurityEvent] = []
                for ev in events:
                    if repo.ingest_event(ev):
                        newly_inserted.append(ev)

                # 2. Evaluate detection rules on newly inserted events
                if newly_inserted:
                    alerts = self.detection_engine.evaluate(newly_inserted)
                    for alert in alerts:
                        if repo.save_alert(alert):
                            cycle_alerts_count += 1

                # 3. Update database watermark
                repo.update_collector_watermark(
                    channel=spec.channel_name,
                    last_record_id=new_watermark,
                    last_event_time=last_time_str,
                    events_collected_delta=len(events),
                )
            elif new_watermark > current_watermark:
                repo.update_collector_watermark(
                    channel=spec.channel_name,
                    last_record_id=new_watermark,
                )

        self.events_collected_total += cycle_events_count
        self.alerts_generated_total += cycle_alerts_count

        return {
            "timestamp": self.last_poll_timestamp,
            "events_collected": cycle_events_count,
            "alerts_generated": cycle_alerts_count,
            "total_events": self.events_collected_total,
            "total_alerts": self.alerts_generated_total,
        }

    def get_status(self, repo: Optional[EventRepository] = None) -> Dict[str, Any]:
        """Generate complete health, channel, and permission status summary."""
        # Ensure every monitored channel has probed health status
        for spec in WINDOWS_CHANNELS:
            if spec.channel_name not in self._channel_health:
                self._channel_health[spec.channel_name] = self.probe_channel(spec.channel_name)

        watermarks = repo.get_all_collector_watermarks() if repo else {}

        channel_summaries = []
        accessible_count = 0
        permission_denied_count = 0

        for spec in WINDOWS_CHANNELS:
            health = self._channel_health.get(spec.channel_name, {})
            accessible = health.get("accessible", False)
            status_label = health.get("status", "UNKNOWN")
            if accessible:
                accessible_count += 1
            if status_label == "PERMISSION_DENIED":
                permission_denied_count += 1

            wm = watermarks.get(spec.channel_name, {})
            channel_summaries.append({
                "channel_name": spec.channel_name,
                "display_name": spec.display_name,
                "accessible": accessible,
                "status": status_label,
                "event_ids": spec.event_ids,
                "error": health.get("error"),
                "description": spec.description,
                "last_record_id": wm.get("last_record_id", health.get("last_record_id", 0)),
                "events_collected": wm.get("events_collected", 0),
                "last_event_time": wm.get("last_event_time"),
                "remediation_guidance": spec.remediation_guidance,
                "remediation_available": spec.remediation_available,
                "remediation_action_id": spec.remediation_action_id,
            })

        # Calculate overall permission status
        if accessible_count == len(WINDOWS_CHANNELS):
            perm_status = "granted"
        elif accessible_count > 0:
            perm_status = "partial"
        else:
            perm_status = "denied"

        overall_guidance = None
        if permission_denied_count > 0:
            overall_guidance = (
                "Windows Security log access is denied. Non-administrator users must be added to the "
                "'Event Log Readers' group to read logon and process auditing logs: "
                "net localgroup \"Event Log Readers\" $env:USERNAME /add"
            )

        return {
            "mode": "local_windows" if self.is_windows else "non_windows",
            "is_windows": self.is_windows,
            "machine_name": self.machine_name,
            "is_local_machine": True,
            "permission_status": perm_status,
            "accessible_channels_count": accessible_count,
            "total_channels_count": len(WINDOWS_CHANNELS),
            "events_collected_total": self.events_collected_total,
            "alerts_generated_total": self.alerts_generated_total,
            "last_poll_timestamp": self.last_poll_timestamp,
            "last_event_timestamp": self.last_event_timestamp,
            "channels": channel_summaries,
            "remediation_guidance": overall_guidance,
        }
