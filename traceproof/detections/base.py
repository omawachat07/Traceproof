"""Abstract base class for TraceProof detection rules."""

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Sequence, Tuple

from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent


class BaseDetectionRule(ABC):
    """Base interface for detection engineering validation rules.

    Provides standardized detection metadata including MITRE ATT&CK mappings,
    intended purpose, required schema fields, and configurable thresholds.
    """

    rule_id: str
    rule_name: str
    description: str
    intended_purpose: str
    severity: str
    mitre_attack: Dict[str, str]
    required_fields: Tuple[str, ...]

    @property
    @abstractmethod
    def thresholds(self) -> Dict[str, Any]:
        """Return currently configured threshold parameters."""

    @property
    def metadata(self) -> Dict[str, Any]:
        """Return standardized rule metadata dictionary."""
        return {
            "rule_id": getattr(self, "rule_id", "UNKNOWN"),
            "rule_name": getattr(self, "rule_name", "Unknown Rule"),
            "description": getattr(self, "description", ""),
            "intended_purpose": getattr(self, "intended_purpose", ""),
            "severity": getattr(self, "severity", "medium"),
            "mitre_attack": getattr(self, "mitre_attack", {}),
            "required_fields": list(getattr(self, "required_fields", ())),
            "thresholds": self.thresholds,
        }

    @abstractmethod
    def evaluate(self, events: Sequence[SecurityEvent]) -> List[Alert]:
        """Evaluate a sequence of security events and return generated alerts."""
