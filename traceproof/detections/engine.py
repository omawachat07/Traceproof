"""Detection Engine for orchestrating and evaluating validation rule packs."""

from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence

from traceproof.detections.audit_log_cleared import AuditLogClearedRule
from traceproof.detections.audit_policy_tampered import AuditPolicyTamperedRule
from traceproof.detections.auth_sequence import SuspiciousAuthSequenceRule
from traceproof.detections.base import BaseDetectionRule
from traceproof.detections.distributed_auth import DistributedAuthAttemptsRule
from traceproof.detections.password_spray import PasswordSprayingRule
from traceproof.detections.privileged_group_addition import PrivilegedGroupAdditionRule
from traceproof.detections.scheduled_task_created import ScheduledTaskCreatedRule
from traceproof.detections.service_installed import SuspiciousServiceInstalledRule
from traceproof.detections.special_privilege_assigned import SpecialPrivilegeAssignedRule
from traceproof.detections.suspicious_process import SuspiciousProcessExecutionRule
from traceproof.detections.suspicious_process_spawn import SuspiciousProcessSpawnRule
from traceproof.detections.user_account_created import UserAccountCreatedRule
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent
from traceproof.storage.repository import EventRepository


@dataclass(frozen=True)
class ExecutionResult:
    """Summary of detection engine execution against storage."""

    total_alerts_detected: int
    new_alerts_saved: int
    duplicate_alerts_ignored: int
    alerts: List[Alert]


def get_default_rules() -> List[BaseDetectionRule]:
    """Return the standard TraceProof detection rule pack."""
    return [
        SuspiciousAuthSequenceRule(),
        PasswordSprayingRule(),
        DistributedAuthAttemptsRule(),
        SuspiciousProcessExecutionRule(),
        UserAccountCreatedRule(),
        PrivilegedGroupAdditionRule(),
        ScheduledTaskCreatedRule(),
        SuspiciousServiceInstalledRule(),
        AuditLogClearedRule(),
        AuditPolicyTamperedRule(),
        SpecialPrivilegeAssignedRule(),
        SuspiciousProcessSpawnRule(),
    ]


class DetectionEngine:
    """Orchestrates detection rule execution and alert persistence."""

    def __init__(self, rules: Optional[Sequence[BaseDetectionRule]] = None):
        if rules is not None:
            self._rules: Dict[str, BaseDetectionRule] = {r.rule_id: r for r in rules}
        else:
            self._rules = {r.rule_id: r for r in get_default_rules()}

    @property
    def rules(self) -> List[BaseDetectionRule]:
        """Return list of registered detection rules."""
        return list(self._rules.values())

    def register_rule(self, rule: BaseDetectionRule) -> None:
        """Add or replace a detection rule in the engine."""
        self._rules[rule.rule_id] = rule

    def get_rule(self, rule_id: str) -> Optional[BaseDetectionRule]:
        """Retrieve a specific registered rule by ID."""
        return self._rules.get(rule_id.strip().upper())

    def list_rules(self) -> List[BaseDetectionRule]:
        """Return all registered detection rules in order."""
        return list(self._rules.values())

    def evaluate(
        self,
        events: Sequence[SecurityEvent],
        rule_ids: Optional[Sequence[str]] = None,
    ) -> List[Alert]:
        """Evaluate events against all or selected registered rules in memory."""
        if rule_ids is not None:
            target_ids = {rid.strip().upper() for rid in rule_ids}
            active_rules = [r for r in self.rules if r.rule_id in target_ids]
        else:
            active_rules = self.rules

        all_alerts: List[Alert] = []
        for rule in active_rules:
            rule_alerts = rule.evaluate(events)
            all_alerts.extend(rule_alerts)

        # Deterministic sorting: by triggered_at ascending, then alert_id ascending
        all_alerts.sort(key=lambda a: (a.triggered_at, a.alert_id))
        return all_alerts

    def evaluate_and_persist(
        self,
        repository: EventRepository,
        events: Optional[Sequence[SecurityEvent]] = None,
        rule_ids: Optional[Sequence[str]] = None,
    ) -> ExecutionResult:
        """Evaluate events (or fetch from repository) and persist alerts idempotently."""
        target_events = events if events is not None else repository.get_events()
        detected_alerts = self.evaluate(target_events, rule_ids=rule_ids)

        new_saved = 0
        duplicate_ignored = 0

        for alert in detected_alerts:
            is_new = repository.save_alert(alert)
            if is_new:
                new_saved += 1
            else:
                duplicate_ignored += 1

        return ExecutionResult(
            total_alerts_detected=len(detected_alerts),
            new_alerts_saved=new_saved,
            duplicate_alerts_ignored=duplicate_ignored,
            alerts=detected_alerts,
        )
