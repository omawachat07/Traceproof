"""Detection Rule GRP-001: User Added to Privileged Group."""

from datetime import timezone
from typing import Any, Dict, List, Optional, Sequence, Set

from traceproof.detections.base import BaseDetectionRule
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent

DEFAULT_PRIVILEGED_GROUPS = (
    "administrators",
    "domain admins",
    "enterprise admins",
    "remote desktop users",
    "backup operators",
    "account operators",
    "schema admins",
    "server operators",
    "dnsadmins",
)


class PrivilegedGroupAdditionRule(BaseDetectionRule):
    """Detection Rule GRP-001: User Added to Privileged Group.

    Conditions:
    1. Event must be group member addition (Event ID 4732 or 4728, or action 'member_added').
    2. The target group must match one of the configured high-privilege groups.
    3. Triggers alert capturing the modified group, the added member, and the actor.
    """

    rule_id = "GRP-001"
    rule_name = "User Added to Privileged Group"
    description = (
        "A user account was added to a high-privilege security group (e.g., Administrators or Domain Admins). "
        "Adversaries frequently assign accounts to privileged groups to achieve persistence and lateral movement."
    )
    intended_purpose = (
        "Detect privilege escalation via direct security group membership modification."
    )
    mitre_attack = {
        "technique_id": "T1098",
        "technique_name": "Account Manipulation",
        "tactic": "Persistence",
        "subtechnique": "T1098",
    }
    attack_tactic = "Persistence"
    attack_technique = "Account Manipulation"
    attack_technique_id = "T1098"
    attack_subtechnique = "T1098"
    required_event_ids = (4732, 4728)
    data_sources = ("Windows Security Event Log",)
    fields_read = ("TargetUserName", "MemberName", "MemberSid", "SubjectUserName")
    required_fields = (
        "event_id",
        "timestamp",
        "event_type",
        "action",
        "user",
    )
    known_limitations = (
        "Does not detect privilege escalation achieved through nested group memberships "
        "unless the target group is directly monitored."
    )
    status = "unit-tested"

    def __init__(
        self,
        privileged_groups: Optional[Sequence[str]] = None,
        min_threshold: int = 1,
        severity: str = "high",
    ):
        self.privileged_groups = (
            [g.lower().strip() for g in privileged_groups]
            if privileged_groups is not None
            else list(DEFAULT_PRIVILEGED_GROUPS)
        )
        self.min_threshold = int(min_threshold)
        self.severity = str(severity).lower()

    @property
    def thresholds(self) -> Dict[str, Any]:
        return {
            "privileged_groups": self.privileged_groups,
            "min_threshold": self.min_threshold,
            "severity": self.severity,
        }

    def evaluate(self, events: Sequence[SecurityEvent]) -> List[Alert]:
        alerts: List[Alert] = []
        matching_events: List[SecurityEvent] = []

        for event in events:
            is_group_event = (
                event.details.get("event_id") in (4732, 4728)
                or (event.event_type == "group" and event.action == "member_added")
            )
            if not is_group_event:
                continue

            raw_ev = event.raw_event or {}
            group_name = (
                event.details.get("target_group_name")
                or event.details.get("group_name")
                or raw_ev.get("TargetUserName")
                or ""
            ).lower().strip()

            # Check if group matches configured privileged groups
            if any(priv_group in group_name for priv_group in self.privileged_groups):
                matching_events.append(event)

        if len(matching_events) >= self.min_threshold:
            for ev in matching_events:
                raw_ev = ev.raw_event or {}
                grp = (
                    ev.details.get("target_group_name")
                    or ev.details.get("group_name")
                    or raw_ev.get("TargetUserName")
                    or "privileged group"
                )
                member = (
                    ev.details.get("member_name")
                    or ev.details.get("member_sid")
                    or raw_ev.get("MemberName")
                    or "unknown"
                )
                actor = ev.details.get("subject_user_name") or ev.user or "unknown"
                observed = {
                    "group_name": grp,
                    "member_name": member,
                    "actor": actor,
                    "event_id": ev.details.get("event_id", 4732),
                    "record_id": ev.details.get("record_id", 0),
                }
                alert = Alert.create(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    title=f"User Added to Privileged Group: {member} -> {grp}",
                    severity=self.severity,
                    description=self.description,
                    explanation=f"Account '{member}' was added to privileged group '{grp}' by '{actor}'.",
                    username=actor,
                    source_ip=ev.source_ip,
                    triggered_at=ev.timestamp,
                    observed_time_window=observed,
                    configured_thresholds=self.thresholds,
                    observed_failures_count=0,
                    supporting_event_ids=[ev.event_id],
                    recommended_action=(
                        f"Review the membership change for group '{grp}' executed by '{actor}'. "
                        f"Confirm authorization for granting privileged rights to '{member}'."
                    ),
                )
                alerts.append(alert)

        return alerts
