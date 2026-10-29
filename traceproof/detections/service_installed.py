"""Detection Rule SVC-001: Suspicious Windows Service Installation."""

from datetime import timezone
from typing import Any, Dict, List, Optional, Sequence, Set

from traceproof.detections.base import BaseDetectionRule
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent

DEFAULT_SUSPICIOUS_SERVICE_PATHS = (
    "\\temp\\",
    "\\appdata\\",
    "\\users\\public\\",
    "\\perflogs\\",
    "powershell",
    "cmd.exe /c",
    "certutil",
    "rundll32",
    "mshta",
)


class SuspiciousServiceInstalledRule(BaseDetectionRule):
    """Detection Rule SVC-001: Suspicious Windows Service Installation.

    Conditions:
    1. Event must be service installation (Event ID 7045 or action 'service_installed').
    2. Inspects ImagePath / command_line for suspicious directories (e.g. Temp, AppData) or script hosts.
    3. Triggers alert capturing service name, binary path, and start type.
    """

    rule_id = "SVC-001"
    rule_name = "Suspicious Windows Service Installed"
    description = (
        "A new Windows service was installed executing from a suspicious directory or executing script "
        "interpreters. Adversaries frequently install malicious services to execute payloads with SYSTEM privileges."
    )
    intended_purpose = (
        "Detect persistence and privilege escalation via anomalous Windows service registrations."
    )
    mitre_attack = {
        "technique_id": "T1543.003",
        "technique_name": "Create or Modify System Process: Windows Service",
        "tactic": "Persistence",
        "subtechnique": "T1543.003",
    }
    attack_tactic = "Persistence"
    attack_technique = "Create or Modify System Process"
    attack_technique_id = "T1543"
    attack_subtechnique = "T1543.003"
    required_event_ids = (7045,)
    data_sources = ("Windows System Event Log",)
    fields_read = ("ServiceName", "ImagePath", "ServiceType", "StartType")
    required_fields = (
        "event_id",
        "timestamp",
        "event_type",
        "action",
        "user",
    )
    known_limitations = (
        "Legitimate software updaters and drivers frequently install services; allowlisting of signed "
        "vendor paths is necessary in enterprise environments."
    )
    status = "unit-tested"

    def __init__(
        self,
        suspicious_patterns: Optional[Sequence[str]] = None,
        min_threshold: int = 1,
        severity: str = "high",
    ):
        self.suspicious_patterns = (
            [p.lower().strip() for p in suspicious_patterns]
            if suspicious_patterns is not None
            else list(DEFAULT_SUSPICIOUS_SERVICE_PATHS)
        )
        self.min_threshold = int(min_threshold)
        self.severity = str(severity).lower()

    @property
    def thresholds(self) -> Dict[str, Any]:
        return {
            "suspicious_patterns": self.suspicious_patterns,
            "min_threshold": self.min_threshold,
            "severity": self.severity,
        }

    def evaluate(self, events: Sequence[SecurityEvent]) -> List[Alert]:
        alerts: List[Alert] = []
        matching_events: List[SecurityEvent] = []

        for event in events:
            is_service_event = (
                event.details.get("event_id") == 7045
                or (event.event_type == "process" and event.action == "service_installed")
            )
            if not is_service_event:
                continue

            raw_ev = event.raw_event or {}
            image_path = (
                event.details.get("command_line")
                or raw_ev.get("ImagePath")
                or ""
            ).lower()

            if any(pat in image_path for pat in self.suspicious_patterns):
                matching_events.append(event)

        if len(matching_events) >= self.min_threshold:
            for ev in matching_events:
                raw_ev = ev.raw_event or {}
                svc_name = (
                    ev.details.get("service_name")
                    or raw_ev.get("ServiceName")
                    or "unknown_service"
                )
                img = ev.details.get("command_line") or raw_ev.get("ImagePath") or "unknown"
                observed = {
                    "service_name": svc_name,
                    "image_path": img,
                    "service_type": ev.details.get("service_type", ""),
                    "start_type": ev.details.get("start_type", ""),
                    "event_id": ev.details.get("event_id", 7045),
                }
                alert = Alert.create(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    title=f"Suspicious Windows Service Installed: {svc_name}",
                    severity=self.severity,
                    description=self.description,
                    explanation=(
                        f"Suspicious Windows service '{svc_name}' installed with image path: {img}."
                    ),
                    username=ev.user or "SYSTEM",
                    source_ip=ev.source_ip,
                    triggered_at=ev.timestamp,
                    observed_time_window=observed,
                    configured_thresholds=self.thresholds,
                    observed_failures_count=0,
                    supporting_event_ids=[ev.event_id],
                    recommended_action=(
                        f"Investigate the binary '{img}' associated with service '{svc_name}'. "
                        f"Verify file signature, creation timestamp, and stop/delete if unauthorized."
                    ),
                )
                alerts.append(alert)

        return alerts
