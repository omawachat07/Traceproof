"""Case management models and exceptions for TraceProof."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

VALID_CASE_STATUSES = {"open", "investigating", "resolved", "closed"}


class CaseError(Exception):
    """Base exception for case operations."""


class CaseNotFoundError(CaseError):
    """Raised when a referenced case ID does not exist."""

    def __init__(self, case_id: str):
        super().__init__(f"Case ID '{case_id}' does not exist.")
        self.case_id = case_id


class AlertNotFoundError(CaseError):
    """Raised when a referenced alert ID does not exist."""

    def __init__(self, alert_id: str):
        super().__init__(f"Alert ID '{alert_id}' does not exist.")
        self.alert_id = alert_id


class InvalidCaseStatusError(CaseError, ValueError):
    """Raised when an invalid case status is provided."""

    def __init__(self, status: str):
        allowed = sorted(VALID_CASE_STATUSES)
        super().__init__(f"Invalid status '{status}'. Allowed statuses: {allowed}")
        self.status = status


class EmptyNoteError(CaseError, ValueError):
    """Raised when note content is empty or blank."""

    def __init__(self):
        super().__init__("Note content cannot be empty.")


@dataclass(frozen=True)
class Case:
    """Incident investigation case aggregating alerts, timeline, and analyst notes."""

    case_id: str
    title: str
    summary: str
    status: str
    severity: str = "medium"
    assigned_analyst: str = "analyst"
    created_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    updated_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    alert_ids: Tuple[str, ...] = field(default_factory=tuple)
    classification: str = "demo"

    def to_dict(self) -> Dict[str, Any]:
        """Convert Case to JSON-serializable dictionary."""
        created_utc = self.created_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        updated_utc = self.updated_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        return {
            "case_id": self.case_id,
            "title": self.title,
            "summary": self.summary,
            "status": self.status,
            "severity": self.severity,
            "assigned_analyst": self.assigned_analyst,
            "created_at": created_utc,
            "updated_at": updated_utc,
            "alert_ids": list(self.alert_ids),
            "classification": self.classification,
        }
