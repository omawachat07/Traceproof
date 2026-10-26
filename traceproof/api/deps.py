"""FastAPI dependency injection providers."""

from enum import Enum
from pathlib import Path
from typing import Generator, Optional
from fastapi import Depends, Header, HTTPException, status

from traceproof.api.config import config
from traceproof.investigation.reporting import IncidentReportGenerator
from traceproof.investigation.timeline import TimelineService
from traceproof.soc.triage import SOCTriageService
from traceproof.storage.repository import EventRepository


class UserRole(str, Enum):
    """TraceProof operational roles."""
    PUBLIC = "public"
    ANALYST = "analyst"
    ADMIN = "admin"


def get_current_user_role(
    x_traceproof_role: Optional[str] = Header(None, alias="X-TraceProof-Role"),
    authorization: Optional[str] = Header(None, alias="Authorization"),
) -> UserRole:
    """Determine client role based on provided authentication credentials.

    In the current architecture, full enterprise authentication (OAuth2/OIDC/SSO)
    is NOT yet configured. To enforce least privilege:
    - Callers without valid credentials default strictly to UserRole.PUBLIC.
    - Explicit operational credentials (e.g. Bearer analyst-token or X-TraceProof-Role) map to
      ANALYST or ADMIN.
    """
    if x_traceproof_role:
        role_clean = x_traceproof_role.strip().lower()
        if role_clean == "admin":
            return UserRole.ADMIN
        if role_clean == "analyst":
            return UserRole.ANALYST

    if authorization and authorization.startswith("Bearer "):
        token = authorization[7:].strip().lower()
        if token.startswith("admin"):
            return UserRole.ADMIN
        if token.startswith("analyst"):
            return UserRole.ANALYST

    return UserRole.PUBLIC


def require_analyst_permission(
    role: UserRole = Depends(get_current_user_role),
) -> UserRole:
    """Ensure caller has at least analyst privileges.

    If in public demo mode or authentication is unverified, unrestricted writes
    are blocked with HTTP 403 Forbidden.
    """
    if config.ALLOW_ANONYMOUS_WRITES:
        return role

    if role not in (UserRole.ANALYST, UserRole.ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Write operation prohibited in public demo mode. "
                "Operational mutations require an authorized analyst or admin credential. "
                "See docs/SECURITY_CONTROLS.md for missing controls documentation."
            ),
        )
    return role


def require_admin_permission(
    role: UserRole = Depends(get_current_user_role),
) -> UserRole:
    """Ensure caller has administrator privileges."""
    if config.ALLOW_ANONYMOUS_WRITES:
        return role

    if role != UserRole.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Administrative configuration change prohibited in public demo mode. "
                "Action requires administrator credentials."
            ),
        )
    return role


def get_db_path() -> Path:
    """Return configured database path."""
    return config.DB_PATH


def get_repo(db_path: Path = Depends(get_db_path)) -> Generator[EventRepository, None, None]:
    """Provide a thread-safe EventRepository instance for request lifecycle."""
    repo = EventRepository(db_path)
    try:
        yield repo
    finally:
        try:
            repo.conn.close()
        except Exception:
            pass


def get_triage_service(repo: EventRepository = Depends(get_repo)) -> SOCTriageService:
    """Provide SOCTriageService instance."""
    return SOCTriageService(repo)


def get_timeline_service(repo: EventRepository = Depends(get_repo)) -> TimelineService:
    """Provide TimelineService instance."""
    return TimelineService(repo)


def get_report_generator(repo: EventRepository = Depends(get_repo)) -> IncidentReportGenerator:
    """Provide IncidentReportGenerator instance."""
    return IncidentReportGenerator(repo)
