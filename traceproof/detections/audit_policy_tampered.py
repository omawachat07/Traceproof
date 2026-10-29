"""Detection Rule POL-001: Windows Audit Policy Modification."""

from datetime import timezone
from typing import Any, Dict, List, Optional, Sequence

from traceproof.detections.base import BaseDetectionRule
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent


class AuditPolicyTamperedRule(BaseDetectionRule):
    """Detection Rule POL-001: Windows Audit Policy Modification.

    Conditions:
    1. Event must indicate audit policy change (Event ID 4719 or action 'modified' on event_type 'audit_policy').
    2. Identifies actor and category of policy change.
    3. Emits high severity alert for security auditing impairment.
    """

    rule_id = "POL-001"
    rule_name = "Windows Audit Policy Tampered"
    description = (
        "The system audit policy was modified. Adversaries may tamper with audit policies to disable "
        "event generation for specific security categories, blinding security operations centers."
    )
    intended_purpose = (
        "Detect defense evasion through the modification or disablement of Windows security auditing policies."
    )
    mitre_attack = {
        "technique_id": "T1562.002",
        "technique_name": "Impair Defenses: Disable Windows Event Logging",
        "tactic": "Defense Evasion",
        "subtechnique": "T1562.002",
    }
    attack_tactic = "Defense Evasion"
    attack_technique = "Impair Defenses"
    attack_technique_id = "T1562"
    attack_subtechnique = "T1562.002"
    required_event_ids = (4719,)
    data_sources = ("Windows Security Event Log",)
    fields_read = ("SubjectUserName", "CategoryId", "SubcategoryId", "AuditPolicyChanges")
    required_fields = (
        "event_id",
        "timestamp",
        "event_type",
        "action",
        "user",
    )
    known_limitations = (
        "Legitimate GPO updates can trigger Event 4719 across all domain hosts during planned policy rollouts."
    )
    status = "unit-tested"

    def __init__(
        self,
        min_threshold: int = 1,
        severity: str = "high",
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
            is_policy_event = (
                event.details.get("event_id") == 4719
                or (event.event_type == "audit_policy" and event.action == "modified")
            )
            if is_policy_event:
                matching_events.append(event)

        if len(matching_events) >= self.min_threshold:
            for ev in matching_events:
                actor = ev.details.get("subject_user_name") or ev.user or "unknown"
                policy_change = ev.details.get("audit_policy_changes") or "Audit policy modified"
                observed = {
                    "actor": actor,
                    "category_id": ev.details.get("category_id", ""),
                    "subcategory_id": ev.details.get("subcategory_id", ""),
                    "audit_policy_changes": policy_change,
                    "event_id": ev.details.get("event_id", 4719),
                }
                alert = Alert.create(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    title=f"Windows Audit Policy Modified by {actor}",
                    severity=self.severity,
                    description=self.description,
                    explanation=f"Windows security audit policy was modified by '{actor}'.",
                    username=actor,
                    source_ip=ev.source_ip,
                    triggered_at=ev.timestamp,
                    observed_time_window=observed,
                    configured_thresholds=self.thresholds,
                    observed_failures_count=0,
                    supporting_event_ids=[ev.event_id],
                    recommended_action=(
                        f"Review audit policy change details executed by '{actor}'. Revert to baseline "
                        f"Group Policy Object (GPO) if changes were unauthorized."
                    ),
                )
                alerts.append(alert)

        return alerts
