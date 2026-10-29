"""Detection Rule LOG-001: Windows Security Audit Log Cleared."""

from datetime import timezone
from typing import Any, Dict, List, Optional, Sequence

from traceproof.detections.base import BaseDetectionRule
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent


class AuditLogClearedRule(BaseDetectionRule):
    """Detection Rule LOG-001: Windows Security Audit Log Cleared.

    Conditions:
    1. Event must indicate log clearing (Event ID 1102 or 104, or action 'cleared').
    2. Identifies the actor and the cleared log channel.
    3. Emits critical severity alert immediately.
    """

    rule_id = "LOG-001"
    rule_name = "Windows Event Log Cleared"
    description = (
        "A Windows event log channel (Security or System) was cleared. Threat actors clear event logs "
        "to remove evidence of intrusions, reconnaissance, and lateral movement."
    )
    intended_purpose = (
        "Detect defense evasion through intentional tampering or clearing of event log records."
    )
    mitre_attack = {
        "technique_id": "T1070.001",
        "technique_name": "Indicator Removal: Clear Windows Event Logs",
        "tactic": "Defense Evasion",
        "subtechnique": "T1070.001",
    }
    attack_tactic = "Defense Evasion"
    attack_technique = "Indicator Removal"
    attack_technique_id = "T1070"
    attack_subtechnique = "T1070.001"
    required_event_ids = (1102, 104)
    data_sources = ("Windows Security Event Log", "Windows System Event Log")
    fields_read = ("SubjectUserName", "BackupPath", "Channel")
    required_fields = (
        "event_id",
        "timestamp",
        "event_type",
        "action",
        "user",
    )
    known_limitations = (
        "Does not capture logs that were cleared prior to enabling log auditing or if an attacker "
        "disables the eventlog service directly via driver tampering."
    )
    status = "unit-tested"

    def __init__(
        self,
        min_threshold: int = 1,
        severity: str = "critical",
    ):
        self.min_threshold = int(min_threshold)
        self.severity = str(severity).lower()

    @property
    def thresholds(self) -> Dict[str, Any]:
        return {
            "min_threshold": self.min_threshold,
            "severity": self.severity,
        }

    def evaluate(self, events: Sequence[SecurityEvent]) -> List[Alert]:
        alerts: List[Alert] = []
        matching_events: List[SecurityEvent] = []

        for event in events:
            is_clear_event = (
                event.details.get("event_id") in (1102, 104)
                or (event.event_type == "audit_log" and event.action == "cleared")
            )
            if is_clear_event:
                matching_events.append(event)

        if len(matching_events) >= self.min_threshold:
            for ev in matching_events:
                actor = ev.details.get("subject_user_name") or ev.user or "unknown"
                ch = ev.details.get("channel", "Security")
                observed = {
                    "cleared_channel": ch,
                    "actor": actor,
                    "event_id": ev.details.get("event_id", 1102),
                    "record_id": ev.details.get("record_id", 0),
                }
                alert = Alert.create(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    title=f"Windows Event Log Cleared: {ch} by {actor}",
                    severity=self.severity,
                    description=self.description,
                    explanation=f"Windows event log channel '{ch}' was cleared by '{actor}'.",
                    username=actor,
                    source_ip=ev.source_ip,
                    triggered_at=ev.timestamp,
                    observed_time_window=observed,
                    configured_thresholds=self.thresholds,
                    observed_failures_count=0,
                    supporting_event_ids=[ev.event_id],
                    recommended_action=(
                        f"Immediately isolate host and investigate account '{actor}'. Check backup logs "
                        f"and SIEM feeds to recover pre-clearing activity records."
                    ),
                )
                alerts.append(alert)

        return alerts
