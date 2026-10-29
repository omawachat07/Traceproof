"""Detection Rule PRIV-001: Special Privileges Assigned to Non-Service Account."""

from datetime import timezone
from typing import Any, Dict, List, Optional, Sequence, Set

from traceproof.detections.base import BaseDetectionRule
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent

DEFAULT_HIGH_RISK_PRIVILEGES = (
    "sedebugprivilege",
    "setakeownershipprivilege",
    "setcbprivilege",
    "seloaddriverprivilege",
    "sebackupprivilege",
    "serestoreprivilege",
    "seimpersonateprivilege",
)

BENIGN_SERVICE_ACCOUNTS = (
    "system",
    "local service",
    "network service",
    "dwm-",
    "umfd-",
)


class SpecialPrivilegeAssignedRule(BaseDetectionRule):
    """Detection Rule PRIV-001: Special Privileges Assigned to Non-Service Account.

    Conditions:
    1. Event must indicate special privileges assignment (Event ID 4672 or action 'special_logon').
    2. Filters out standard Windows background service accounts (SYSTEM, LOCAL SERVICE, NETWORK SERVICE).
    3. Checks for high-risk privileges (e.g., SeDebugPrivilege, SeLoadDriverPrivilege).
    4. Triggers alert for non-standard administrative or user logons.
    """

    rule_id = "PRIV-001"
    rule_name = "High-Risk Privileges Assigned to Account"
    description = (
        "Special high-risk privileges (such as SeDebugPrivilege or SeLoadDriverPrivilege) were assigned "
        "to a non-service user logon. Adversaries leverage these privileges to inject into processes, "
        "dump credentials from LSASS, or bypass filesystem access controls."
    )
    intended_purpose = (
        "Detect abnormal high-privilege interactive logons indicative of potential credential abuse "
        "or administrative token elevation."
    )
    mitre_attack = {
        "technique_id": "T1078.002",
        "technique_name": "Valid Accounts: Domain Accounts",
        "tactic": "Privilege Escalation",
        "subtechnique": "T1078.002",
    }
    attack_tactic = "Privilege Escalation"
    attack_technique = "Valid Accounts"
    attack_technique_id = "T1078"
    attack_subtechnique = "T1078.002"
    required_event_ids = (4672,)
    data_sources = ("Windows Security Event Log",)
    fields_read = ("SubjectUserName", "PrivilegeList")
    required_fields = (
        "event_id",
        "timestamp",
        "event_type",
        "action",
        "user",
    )
    known_limitations = (
        "Legitimate local administrators logging in interactively will generate Event 4672; "
        "requires baseline correlation with approved administrative logon schedules."
    )
    status = "unit-tested"

    def __init__(
        self,
        high_risk_privileges: Optional[Sequence[str]] = None,
        ignored_accounts: Optional[Sequence[str]] = None,
        min_threshold: int = 1,
        severity: str = "medium",
    ):
        self.high_risk_privileges = (
            [p.lower().strip() for p in high_risk_privileges]
            if high_risk_privileges is not None
            else list(DEFAULT_HIGH_RISK_PRIVILEGES)
        )
        self.ignored_accounts = (
            [a.lower().strip() for a in ignored_accounts]
            if ignored_accounts is not None
            else list(BENIGN_SERVICE_ACCOUNTS)
        )
        self.min_threshold = int(min_threshold)
        self.severity = str(severity).lower()

    @property
    def thresholds(self) -> Dict[str, Any]:
        return {
            "high_risk_privileges": self.high_risk_privileges,
            "ignored_accounts": self.ignored_accounts,
            "min_threshold": self.min_threshold,
            "severity": self.severity,
        }

    def evaluate(self, events: Sequence[SecurityEvent]) -> List[Alert]:
        alerts: List[Alert] = []
        matching_events: List[SecurityEvent] = []

        for event in events:
            is_priv_event = (
                event.details.get("event_id") == 4672
                or (event.event_type == "privilege" and event.action == "special_logon")
            )
            if not is_priv_event:
                continue

            actor = (
                event.details.get("subject_user_name")
                or event.user
                or ""
            ).lower().strip()

            # Ignore benign Windows service accounts
            if any(svc in actor for svc in self.ignored_accounts):
                continue

            raw_ev = event.raw_event or {}
            priv_list = (
                event.details.get("privilege_list")
                or raw_ev.get("PrivilegeList")
                or ""
            ).lower()

            if any(priv in priv_list for priv in self.high_risk_privileges):
                matching_events.append(event)

        if len(matching_events) >= self.min_threshold:
            for ev in matching_events:
                raw_ev = ev.raw_event or {}
                actor = ev.details.get("subject_user_name") or ev.user or "unknown"
                priv_list = ev.details.get("privilege_list") or raw_ev.get("PrivilegeList") or ""
                observed = {
                    "user": actor,
                    "privileges": priv_list,
                    "event_id": ev.details.get("event_id", 4672),
                }
                alert = Alert.create(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    title=f"High-Risk Privileges Assigned to Account: {actor}",
                    severity=self.severity,
                    description=self.description,
                    explanation=f"High-risk privileges assigned to user account '{actor}'.",
                    username=actor,
                    source_ip=ev.source_ip,
                    triggered_at=ev.timestamp,
                    observed_time_window=observed,
                    configured_thresholds=self.thresholds,
                    observed_failures_count=0,
                    supporting_event_ids=[ev.event_id],
                    recommended_action=(
                        f"Verify why account '{actor}' was granted elevated operating system rights. "
                        f"Ensure administrative logons adhere to privileged access workstations (PAW)."
                    ),
                )
                alerts.append(alert)

        return alerts
