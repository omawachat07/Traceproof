"""Detection Rule TASK-001: Scheduled Task Persistence Created."""

from datetime import timezone
import re
from typing import Any, Dict, List, Optional, Sequence, Set

from traceproof.detections.base import BaseDetectionRule
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent

DEFAULT_SUSPICIOUS_TASK_INDICATORS = (
    "powershell",
    "cmd.exe",
    "wscript",
    "cscript",
    "mshta",
    "certutil",
    "rundll32",
    "regsvr32",
    "bitsadmin",
    "\\temp\\",
    "\\appdata\\",
    "\\users\\public\\",
    "-enc",
    "-encodedcommand",
    "downloadstring",
)


class ScheduledTaskCreatedRule(BaseDetectionRule):
    """Detection Rule TASK-001: Scheduled Task Persistence Created.

    Conditions:
    1. Event must be scheduled task creation (Event ID 4698 or action 'created' on event_type 'task').
    2. Inspects task_content or command_line for suspicious script hosts, lolbins, or temp paths.
    3. Excludes benign standard Microsoft scheduled tasks unless explicitly matching suspicious flags.
    """

    rule_id = "TASK-001"
    rule_name = "Scheduled Task Persistence Indicator"
    description = (
        "A Windows scheduled task was registered with suspicious command-line execution parameters "
        "or executable paths located in writable user directories. Adversaries use scheduled tasks "
        "for persistence and privilege escalation."
    )
    intended_purpose = (
        "Detect the creation of suspicious scheduled tasks used for persistent code execution."
    )
    mitre_attack = {
        "technique_id": "T1053.005",
        "technique_name": "Scheduled Task/Job: Scheduled Task",
        "tactic": "Persistence",
        "subtechnique": "T1053.005",
    }
    attack_tactic = "Persistence"
    attack_technique = "Scheduled Task/Job"
    attack_technique_id = "T1053"
    attack_subtechnique = "T1053.005"
    required_event_ids = (4698,)
    data_sources = ("Windows Security Event Log",)
    fields_read = ("TaskName", "TaskContent", "SubjectUserName")
    required_fields = (
        "event_id",
        "timestamp",
        "event_type",
        "action",
        "user",
    )
    known_limitations = (
        "Requires Windows Security Audit Policy for 'Audit Other Object Access Events' (Scheduled Tasks) "
        "to be enabled in Group Policy; otherwise Event 4698 is not emitted."
    )
    status = "unit-tested"

    def __init__(
        self,
        indicators: Optional[Sequence[str]] = None,
        min_threshold: int = 1,
        severity: str = "high",
    ):
        self.indicators = (
            [ind.lower().strip() for ind in indicators]
            if indicators is not None
            else list(DEFAULT_SUSPICIOUS_TASK_INDICATORS)
        )
        self.min_threshold = int(min_threshold)
        self.severity = str(severity).lower()

    @property
    def thresholds(self) -> Dict[str, Any]:
        return {
            "indicators": self.indicators,
            "min_threshold": self.min_threshold,
            "severity": self.severity,
        }

    def evaluate(self, events: Sequence[SecurityEvent]) -> List[Alert]:
        alerts: List[Alert] = []
        matching_events: List[SecurityEvent] = []

        for event in events:
            is_task_event = (
                event.details.get("event_id") == 4698
                or (event.event_type == "task" and event.action == "created")
            )
            if not is_task_event:
                continue

            raw_ev = event.raw_event or {}
            content = (
                event.details.get("task_content")
                or event.details.get("command_line")
                or raw_ev.get("TaskContent")
                or ""
            ).lower()
            task_name = (
                event.details.get("task_name")
                or raw_ev.get("TaskName")
                or ""
            ).lower()

            # Check if any indicator appears in task content or name
            combined_text = f"{task_name} {content}"
            if any(ind in combined_text for ind in self.indicators):
                matching_events.append(event)

        if len(matching_events) >= self.min_threshold:
            for ev in matching_events:
                raw_ev = ev.raw_event or {}
                t_name = ev.details.get("task_name") or raw_ev.get("TaskName") or "unnamed_task"
                actor = ev.details.get("subject_user_name") or ev.user or "unknown"
                observed = {
                    "task_name": t_name,
                    "actor": actor,
                    "task_content_sample": (ev.details.get("task_content") or "")[:200],
                    "event_id": ev.details.get("event_id", 4698),
                }
                alert = Alert.create(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    title=f"Suspicious Scheduled Task Created: {t_name}",
                    severity=self.severity,
                    description=self.description,
                    explanation=f"Suspicious scheduled task '{t_name}' created by '{actor}'.",
                    username=actor,
                    source_ip=ev.source_ip,
                    triggered_at=ev.timestamp,
                    observed_time_window=observed,
                    configured_thresholds=self.thresholds,
                    observed_failures_count=0,
                    supporting_event_ids=[ev.event_id],
                    recommended_action=(
                        f"Inspect scheduled task XML definition and actions for '{t_name}' to "
                        f"identify invoked binaries, arguments, and trigger conditions."
                    ),
                )
                alerts.append(alert)

        return alerts
