"""SOC Operations data models, lifecycle transitions, and typed exceptions for TraceProof."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


# Valid SOC Alert Lifecycle Statuses
VALID_ALERT_STATUSES = {
    "new",
    "triaged",
    "investigating",
    "escalated",
    "resolved",
    "false_positive",
}

# State Machine: Allowed Transitions from each current status
ALLOWED_ALERT_TRANSITIONS: Dict[str, Tuple[str, ...]] = {
    "new": ("triaged", "investigating", "escalated", "false_positive"),
    "triaged": ("investigating", "escalated", "resolved", "false_positive"),
    "investigating": ("triaged", "escalated", "resolved", "false_positive"),
    "escalated": ("investigating", "resolved", "false_positive"),
    "resolved": ("investigating", "triaged"),      # Reopen if new evidence surfaces
    "false_positive": ("triaged", "investigating"), # Reopen if triage decision was mistaken
}


class InvalidAlertStatusTransitionError(ValueError):
    """Raised when an alert status transition violates the SOC lifecycle state machine."""

    def __init__(self, current_status: str, new_status: str):
        self.current_status = current_status
        self.new_status = new_status
        allowed = ALLOWED_ALERT_TRANSITIONS.get(current_status, ())
        msg = (
            f"Invalid alert status transition from '{current_status}' to '{new_status}'. "
            f"Allowed transitions from '{current_status}': {sorted(allowed) if allowed else 'None'}"
        )
        super().__init__(msg)


@dataclass(frozen=True)
class AlertHistoryEntry:
    """Immutable audit trail record documenting alert lifecycle and assignment activity."""

    history_id: Optional[int]
    alert_id: str
    timestamp: datetime
    actor: str
    action: str
    field_name: Optional[str] = None
    previous_value: Optional[str] = None
    new_value: Optional[str] = None
    reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert entry into serializable dictionary."""
        utc_ts = self.timestamp.astimezone(timezone.utc)
        return {
            "history_id": self.history_id,
            "alert_id": self.alert_id,
            "timestamp": utc_ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "actor": self.actor,
            "action": self.action,
            "field_name": self.field_name,
            "previous_value": self.previous_value,
            "new_value": self.new_value,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class IngestionSource:
    """Registered telemetry source metadata."""

    source_id: str
    name: str
    source_type: str  # 'file', 'synthetic', 'syslog', 'api'
    format: str       # 'json', 'jsonl', 'csv'
    description: str
    registered_at: datetime
    last_ingested_at: Optional[datetime] = None
    most_recent_status: str = "never_run"  # 'success', 'partial', 'failed', 'never_run'

    def to_dict(self) -> Dict[str, Any]:
        """Convert source metadata to dictionary."""
        return {
            "source_id": self.source_id,
            "name": self.name,
            "source_type": self.source_type,
            "format": self.format,
            "description": self.description,
            "registered_at": self.registered_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "last_ingested_at": self.last_ingested_at.strftime("%Y-%m-%dT%H:%M:%SZ") if self.last_ingested_at else None,
            "most_recent_status": self.most_recent_status,
        }


@dataclass(frozen=True)
class IngestionRunRecord:
    """Persistent audit log of an ingestion run."""

    run_id: str
    source_id: Optional[str]
    source_path: str
    started_at: datetime
    completed_at: Optional[datetime]
    status: str  # 'success', 'partial', 'failed'
    accepted_count: int
    duplicate_count: int
    malformed_count: int
    error_summary: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert run record to dictionary."""
        return {
            "run_id": self.run_id,
            "source_id": self.source_id,
            "source_path": self.source_path,
            "started_at": self.started_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "completed_at": self.completed_at.strftime("%Y-%m-%dT%H:%M:%SZ") if self.completed_at else None,
            "status": self.status,
            "accepted_count": self.accepted_count,
            "duplicate_count": self.duplicate_count,
            "malformed_count": self.malformed_count,
            "error_summary": self.error_summary,
        }


@dataclass(frozen=True)
class PlaybookStep:
    """Individual advisory action in a safe SOC response playbook."""

    step_number: int
    title: str
    action_type: str  # 'evidence_review', 'user_verification', 'credential_review', 'containment_plan', 'forensic_advisory'
    description: str
    guidance: str
    requires_approval: bool = True

    def to_dict(self) -> Dict[str, Any]:
        """Convert playbook step to dictionary."""
        return {
            "step_number": self.step_number,
            "title": self.title,
            "action_type": self.action_type,
            "description": self.description,
            "guidance": self.guidance,
            "requires_approval": self.requires_approval,
        }


@dataclass(frozen=True)
class Playbook:
    """Structured, safe SOC response playbook."""

    playbook_id: str
    version: str
    name: str
    description: str
    triggering_rules: Tuple[str, ...]
    supporting_evidence_fields: Tuple[str, ...]
    steps: Tuple[PlaybookStep, ...]
    requires_human_approval: bool = True
    safety_disclaimer: str = (
        "SAFE RESPONSE ADVISORY: This playbook is strictly consultative and advisory. "
        "It provides standard operating procedure guidance and simulates triage steps. "
        "TraceProof will NEVER disable user accounts, terminate processes, modify firewall rules, "
        "or execute active network containment actions."
    )

    def to_dict(self) -> Dict[str, Any]:
        """Convert playbook definition to dictionary."""
        return {
            "playbook_id": self.playbook_id,
            "version": self.version,
            "name": self.name,
            "description": self.description,
            "triggering_rules": list(self.triggering_rules),
            "supporting_evidence_fields": list(self.supporting_evidence_fields),
            "requires_human_approval": self.requires_human_approval,
            "safety_disclaimer": self.safety_disclaimer,
            "steps": [s.to_dict() for s in self.steps],
        }


@dataclass(frozen=True)
class PlaybookExecutionResult:
    """Audit record capturing the safe simulation of a response playbook."""

    run_id: str
    playbook_id: str
    alert_id: str
    executed_at: datetime
    analyst: str
    approved: bool
    status: str  # 'simulated', 'completed', 'pending_approval'
    simulated_actions: List[Dict[str, Any]]
    summary: str

    def to_dict(self) -> Dict[str, Any]:
        """Convert simulation execution result to dictionary."""
        return {
            "run_id": self.run_id,
            "playbook_id": self.playbook_id,
            "alert_id": self.alert_id,
            "executed_at": self.executed_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "analyst": self.analyst,
            "approved": self.approved,
            "status": self.status,
            "simulated_actions": self.simulated_actions,
            "summary": self.summary,
        }
