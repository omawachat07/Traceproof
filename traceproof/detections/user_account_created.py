"""Detection Rule USER-001: Local User Account Created."""

from datetime import timezone
from typing import Any, Dict, List, Optional, Sequence, Set

from traceproof.detections.base import BaseDetectionRule
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent


class UserAccountCreatedRule(BaseDetectionRule):
    """Detection Rule USER-001: Local User Account Created.

    Conditions:
    1. Event must be account creation (Event ID 4720 or action 'created' on event_type 'account').
    2. Excludes machine/computer accounts ending with '$'.
    3. Triggers alert capturing target username and the actor identity.
    """

    rule_id = "USER-001"
    rule_name = "Local User Account Created"
    description = (
        "A local user account was created. Adversaries may create local accounts to maintain "
        "persistent access to victim systems without needing to repeatedly exploit vulnerabilities."
    )
    intended_purpose = (
        "Detect the creation of local accounts to identify potential persistence mechanisms "
        "or unauthorized credential provisioning."
    )
    mitre_attack = {
        "technique_id": "T1136.001",
        "technique_name": "Create Account: Local Account",
        "tactic": "Persistence",
        "subtechnique": "T1136.001",
    }
    attack_tactic = "Persistence"
    attack_technique = "Create Account"
    attack_technique_id = "T1136"
    attack_subtechnique = "T1136.001"
    required_event_ids = (4720,)
    data_sources = ("Windows Security Event Log",)
    fields_read = ("TargetUserName", "SubjectUserName", "TargetSid", "SubjectDomainName")
    required_fields = (
        "event_id",
        "timestamp",
        "event_type",
        "action",
        "user",
    )
    known_limitations = (
        "Does not differentiate between legitimate IT administrative provisioning and unauthorized "
        "account creation without external HR/ticketing system correlation."
    )
    status = "unit-tested"

    def __init__(
        self,
        min_accounts_threshold: int = 1,
        severity: str = "medium",
        ignored_account_suffixes: Optional[Sequence[str]] = None,
    ):
        self.min_accounts_threshold = int(min_accounts_threshold)
        self.severity = str(severity).lower()
        self.ignored_account_suffixes = (
            tuple(ignored_account_suffixes) if ignored_account_suffixes else ("$",)
        )

    @property
    def thresholds(self) -> Dict[str, Any]:
        return {
            "min_accounts_threshold": self.min_accounts_threshold,
            "severity": self.severity,
            "ignored_suffixes": list(self.ignored_account_suffixes),
        }

    def evaluate(self, events: Sequence[SecurityEvent]) -> List[Alert]:
        alerts: List[Alert] = []
        matching_events: List[SecurityEvent] = []

        for event in events:
            # Check for Event 4720 or account creation semantics
            is_4720 = event.details.get("event_id") == 4720
            is_account_created = (
                event.event_type == "account" and event.action == "created" and event.status == "success"
            )
            if not (is_4720 or is_account_created):
                continue

            raw_ev = event.raw_event or {}
            target_user = (
                event.details.get("target_user_name")
                or raw_ev.get("TargetUserName")
                or ""
            )

            # Skip machine/computer accounts
            if any(target_user.endswith(suffix) for suffix in self.ignored_account_suffixes):
                continue

            matching_events.append(event)

        if len(matching_events) >= self.min_accounts_threshold:
            for ev in matching_events:
                raw_ev = ev.raw_event or {}
                target_user = (
                    ev.details.get("target_user_name")
                    or raw_ev.get("TargetUserName")
                    or "unknown"
                )
                actor = ev.details.get("subject_user_name") or ev.user or "unknown"
                observed = {
                    "created_user": target_user,
                    "created_by": actor,
                    "target_sid": ev.details.get("target_sid", ""),
                    "event_id": ev.details.get("event_id", 4720),
                    "record_id": ev.details.get("record_id", 0),
                }
                alert = Alert.create(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    title=f"Local User Account Created: {target_user} by {actor}",
                    severity=self.severity,
                    description=self.description,
                    explanation=(
                        f"Local user account '{target_user}' was created by '{actor}' on host "
                        f"{ev.details.get('computer', 'localhost')}."
                    ),
                    username=actor,
                    source_ip=ev.source_ip,
                    triggered_at=ev.timestamp,
                    observed_time_window=observed,
                    configured_thresholds=self.thresholds,
                    observed_failures_count=0,
                    supporting_event_ids=[ev.event_id],
                    recommended_action=(
                        f"Confirm whether the creation of local user '{target_user}' by '{actor}' "
                        f"was an authorized administrative action."
                    ),
                )
                alerts.append(alert)

        return alerts
