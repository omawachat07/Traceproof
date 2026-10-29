"""Alert data model for TraceProof."""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from typing import Any, Dict, Optional, Sequence, Tuple


def compute_alert_fingerprint(
    rule_id: str,
    username: str,
    source_ip: Optional[str],
    supporting_event_ids: Sequence[str],
) -> str:
    """Compute a deterministic SHA-256 fingerprint for deduplication.

    Identical rule executions against the same supporting events will yield
    the exact same fingerprint, preventing duplicate alerts across runs.
    """
    sorted_ids = ",".join(sorted(supporting_event_ids))
    ip_str = source_ip or ""
    payload = f"{rule_id}:{username}:{ip_str}:{sorted_ids}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Alert:
    """Structured security alert representing detected suspicious activity."""

    alert_id: str
    rule_id: str
    rule_name: str
    title: str
    severity: str
    description: str
    explanation: str
    username: str
    source_ip: Optional[str] = None
    triggered_at: datetime = None  # type: ignore
    observed_time_window: Dict[str, Any] = None  # type: ignore
    configured_thresholds: Dict[str, Any] = None  # type: ignore
    observed_failures_count: int = 0
    supporting_event_ids: Tuple[str, ...] = ()
    recommended_action: str = ""
    fingerprint: str = ""
    created_at: Optional[datetime] = None
    status: str = "new"
    assigned_to: Optional[str] = None
    disposition_reason: Optional[str] = None
    updated_at: Optional[datetime] = None
    priority: Optional[str] = None
    priority_reason: Optional[str] = None

    @property
    def details(self) -> Dict[str, Any]:
        """Convenience alias for observed context window."""
        return self.observed_time_window or {}

    @classmethod
    def create(
        cls,
        rule_id: str,
        rule_name: str,
        title: str,
        severity: str,
        description: str,
        explanation: str,
        username: str,
        source_ip: Optional[str],
        triggered_at: datetime,
        observed_time_window: Dict[str, Any],
        configured_thresholds: Dict[str, Any],
        observed_failures_count: int,
        supporting_event_ids: Sequence[str],
        recommended_action: str,
    ) -> "Alert":
        """Factory constructor ensuring deterministic ID and fingerprint calculation."""
        tuple_ids = tuple(supporting_event_ids)
        fingerprint = compute_alert_fingerprint(
            rule_id=rule_id,
            username=username,
            source_ip=source_ip,
            supporting_event_ids=tuple_ids,
        )
        alert_id = f"alt-{fingerprint[:16]}"
        utc_triggered = (
            triggered_at
            if triggered_at.tzinfo is not None
            else triggered_at.replace(tzinfo=timezone.utc)
        ).astimezone(timezone.utc)

        return cls(
            alert_id=alert_id,
            rule_id=rule_id,
            rule_name=rule_name,
            title=title,
            severity=severity,
            description=description,
            explanation=explanation,
            username=username,
            source_ip=source_ip,
            triggered_at=utc_triggered,
            observed_time_window=observed_time_window,
            configured_thresholds=configured_thresholds,
            observed_failures_count=observed_failures_count,
            supporting_event_ids=tuple_ids,
            recommended_action=recommended_action,
            fingerprint=fingerprint,
        )

    def to_dict(self) -> Dict[str, Any]:
        """Convert alert into a JSON-serializable dictionary."""
        utc_ts = self.triggered_at.astimezone(timezone.utc)
        return {
            "alert_id": self.alert_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "title": self.title,
            "severity": self.severity,
            "description": self.description,
            "explanation": self.explanation,
            "username": self.username,
            "source_ip": self.source_ip,
            "triggered_at": utc_ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "observed_time_window": self.observed_time_window,
            "configured_thresholds": self.configured_thresholds,
            "observed_failures_count": self.observed_failures_count,
            "supporting_event_ids": list(self.supporting_event_ids),
            "recommended_action": self.recommended_action,
            "fingerprint": self.fingerprint,
            "created_at": self.created_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if self.created_at else None,
            "status": self.status,
            "assigned_to": self.assigned_to,
            "disposition_reason": self.disposition_reason,
            "updated_at": self.updated_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if self.updated_at else None,
            "priority": self.priority,
            "priority_reason": self.priority_reason,
        }
