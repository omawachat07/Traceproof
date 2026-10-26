"""Normalized Security Event Schema for TraceProof."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional


@dataclass(frozen=True)
class SecurityEvent:
    """Normalized security event representation.

    Follows common SIEM/OCSF/ECS normalization principles for cross-source
    detection rule execution and incident investigation.
    """

    event_id: str
    timestamp: datetime
    event_type: str
    action: str
    status: str
    user: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    severity: str = "low"
    details: Dict[str, Any] = field(default_factory=dict)
    raw_event: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert the normalized event into a JSON-serializable dictionary."""
        # Ensure UTC ISO 8601 formatting
        utc_ts = self.timestamp.astimezone(timezone.utc)
        iso_str = utc_ts.strftime("%Y-%m-%dT%H:%M:%SZ")

        return {
            "event_id": self.event_id,
            "timestamp": iso_str,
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
            "raw_event": self.raw_event,
        }
