"""Analyst investigation notes model for TraceProof."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict


@dataclass(frozen=True)
class CaseNote:
    """An append-only analyst investigation note attached to a case."""

    note_id: str
    case_id: str
    content: str
    analyst: str = "analyst"
    created_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    def to_dict(self) -> Dict[str, Any]:
        """Convert note to JSON-serializable dictionary."""
        created_utc = self.created_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "note_id": self.note_id,
            "case_id": self.case_id,
            "analyst": self.analyst,
            "content": self.content,
            "created_at": created_utc,
        }
