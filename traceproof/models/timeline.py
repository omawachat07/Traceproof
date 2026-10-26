"""Timeline data models for TraceProof incident investigations."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple


@dataclass(frozen=True)
class TimelineEvent:
    """An evidence-linked security event positioned in an investigation timeline."""

    event_id: str
    timestamp: datetime
    event_type: str
    action: str
    status: str
    user: str
    source_ip: str
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    severity: str = "low"
    details: Dict[str, Any] = field(default_factory=dict)
    related_alert_ids: Tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, Any]:
        """Convert TimelineEvent to JSON-serializable dictionary."""
        utc_ts = self.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "event_id": self.event_id,
            "timestamp": utc_ts,
            "event_type": self.event_type,
            "action": self.action,
            "status": self.status,
            "user": self.user,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "severity": self.severity,
            "details": self.details,
            "related_alert_ids": list(self.related_alert_ids),
        }


@dataclass(frozen=True)
class CaseTimeline:
    """Chronologically ordered, evidence-linked event sequence for an incident case."""

    case_id: str
    events: Tuple[TimelineEvent, ...]
    total_events: int
    total_alerts: int
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert CaseTimeline to JSON-serializable dictionary."""
        start_utc = (
            self.start_time.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if self.start_time
            else None
        )
        end_utc = (
            self.end_time.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if self.end_time
            else None
        )
        return {
            "case_id": self.case_id,
            "total_events": self.total_events,
            "total_alerts": self.total_alerts,
            "start_time": start_utc,
            "end_time": end_utc,
            "events": [e.to_dict() for e in self.events],
        }
