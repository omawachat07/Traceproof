"""Data models for accounts, credentials, and user sessions."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, Optional


@dataclass(frozen=True)
class User:
    """TraceProof system account."""

    user_id: str
    username: str
    email: str
    password_hash: str
    display_name: str
    role: str = "analyst"
    is_active: bool = True
    created_at: datetime = datetime.now()
    updated_at: datetime = datetime.now()

    def to_safe_dict(self) -> Dict[str, Any]:
        """Return public/analyst-facing profile without credentials."""
        return {
            "user_id": self.user_id,
            "username": self.username,
            "email": self.email,
            "display_name": self.display_name,
            "role": self.role,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat() if hasattr(self.created_at, "isoformat") else str(self.created_at),
            "updated_at": self.updated_at.isoformat() if hasattr(self.updated_at, "isoformat") else str(self.updated_at),
        }


@dataclass(frozen=True)
class UserSession:
    """Active server-side session."""

    session_id: str
    user_id: str
    created_at: datetime
    expires_at: datetime
    last_activity_at: datetime
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None

    def is_expired(self, now: Optional[datetime] = None) -> bool:
        """Check if the session has expired."""
        from datetime import timezone
        current = now or datetime.now(timezone.utc)
        exp = self.expires_at
        if exp.tzinfo is None and current.tzinfo is not None:
            current = current.replace(tzinfo=None)
        elif exp.tzinfo is not None and current.tzinfo is None:
            exp = exp.replace(tzinfo=None)
        return current >= exp

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "user_id": self.user_id,
            "created_at": self.created_at.isoformat() if hasattr(self.created_at, "isoformat") else str(self.created_at),
            "expires_at": self.expires_at.isoformat() if hasattr(self.expires_at, "isoformat") else str(self.expires_at),
            "last_activity_at": self.last_activity_at.isoformat() if hasattr(self.last_activity_at, "isoformat") else str(self.last_activity_at),
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
        }
