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
    attack_tactic: str
    attack_technique: str
    attack_subtechnique: str
    required_event_ids: Tuple[int, ...]
    data_sources: Tuple[str, ...]
    fields_read: Tuple[str, ...]
    required_fields: Tuple[str, ...]
    known_limitations: str
    status: str = "exists"

    @property
    @abstractmethod
    def thresholds(self) -> Dict[str, Any]:
        """Return currently configured threshold parameters."""

    @property
    def metadata(self) -> Dict[str, Any]:
        """Return standardized rule metadata dictionary."""
        mitre = getattr(self, "mitre_attack", {})
        return {
            "rule_id": getattr(self, "rule_id", "UNKNOWN"),
            "rule_name": getattr(self, "rule_name", "Unknown Rule"),
            "description": getattr(self, "description", ""),
            "intended_purpose": getattr(self, "intended_purpose", ""),
            "severity": getattr(self, "severity", "medium"),
            "mitre_attack": mitre,
            "attack_tactic": getattr(self, "attack_tactic", mitre.get("tactic", "")),
            "attack_technique": getattr(self, "attack_technique", mitre.get("technique_name", "")),
            "attack_technique_id": getattr(self, "attack_technique_id", mitre.get("technique_id", "")),
            "attack_subtechnique": getattr(self, "attack_subtechnique", mitre.get("subtechnique", mitre.get("technique_id", ""))),
            "required_event_ids": list(getattr(self, "required_event_ids", ())),
            "data_sources": list(getattr(self, "data_sources", ())),
            "fields_read": list(getattr(self, "fields_read", getattr(self, "required_fields", ()))),
            "required_fields": list(getattr(self, "required_fields", ())),
            "thresholds": self.thresholds,
            "known_limitations": getattr(self, "known_limitations", ""),
            "status": getattr(self, "status", "exists"),
        }

    @abstractmethod
    def evaluate(self, events: Sequence[SecurityEvent]) -> List[Alert]:
        """Evaluate a sequence of security events and return generated alerts."""
