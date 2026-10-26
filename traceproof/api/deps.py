"""FastAPI dependency injection providers."""

from enum import Enum
from pathlib import Path
from typing import Generator, Optional
from fastapi import Cookie, Depends, Header, HTTPException, Request, status

from traceproof.api.config import config
from traceproof.auth.models import User, UserSession
from traceproof.auth.service import AuthService
from traceproof.investigation.reporting import IncidentReportGenerator
from traceproof.investigation.timeline import TimelineService
from traceproof.soc.triage import SOCTriageService
from traceproof.storage.repository import EventRepository


class UserRole(str, Enum):
    """TraceProof operational roles."""
    PUBLIC = "public"
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"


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


def get_auth_service(repo: EventRepository = Depends(get_repo)) -> AuthService:
    """Provide AuthService instance wired to current repository database connection."""
    return AuthService(repo)


def get_current_session(
    traceproof_session: Optional[str] = Cookie(None, alias="traceproof_session"),
    authorization: Optional[str] = Header(None, alias="Authorization"),
    auth_svc: AuthService = Depends(get_auth_service),
) -> Optional[UserSession]:
    """Resolve active session from secure HttpOnly cookie or Bearer token."""
    # 1. Check HttpOnly cookie
    if traceproof_session:
        session = auth_svc.get_session(traceproof_session.strip())
        if session:
            return session

    # 2. Check Bearer token as potential session token
    if authorization and authorization.startswith("Bearer "):
        token = authorization[7:].strip()
        if token:
            session = auth_svc.get_session(token)
            if session:
                return session

    return None


def get_current_user(
    session: Optional[UserSession] = Depends(get_current_session),
    auth_svc: AuthService = Depends(get_auth_service),
) -> Optional[User]:
    """Retrieve current authenticated user if active session exists."""
    if not session:
        return None
    user = auth_svc.get_user_by_id(session.user_id)
    if not user or not user.is_active:
        return None
    return user


def require_authenticated_user(
    request: Request,
    user: Optional[User] = Depends(get_current_user),
    auth_svc: AuthService = Depends(get_auth_service),
) -> User:
    """Ensure caller has a valid, active authenticated session."""
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please sign in to access this resource.",
        )

    # Enforce quarantine for accounts requiring first-login password change
    if auth_svc.requires_password_change(user.user_id):
        allowed_paths = {
            "/api/v1/auth/me",
            "/api/v1/auth/password",
            "/api/v1/auth/change-password",
            "/api/v1/auth/logout",
            "/api/v1/auth/profile",
            "/api/v1/auth/sessions",
        }
        if request.url.path not in allowed_paths:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Temporary bootstrap password change required before accessing platform resources.",
            )

    return user


def get_current_user_role(
    user: Optional[User] = Depends(get_current_user),
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    x_traceproof_role: Optional[str] = Header(None, alias="X-TraceProof-Role"),
    auth_svc: AuthService = Depends(get_auth_service),
) -> UserRole:
    """Determine client role based on verified authentication credentials.

    Priority order:
    1. Explicit Bearer token header (overrides ambient session cookie).
    2. Active authenticated user session (Cookie).
    3. Static API Keys (X-API-Key).
    4. Development role header override (blocked in production).
    5. Fallback: UserRole.PUBLIC (least privilege).
    """
    # 1. Bearer Token Verification (explicit header takes priority)
    if authorization is not None:
        if not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid Authorization header format. Expected 'Bearer <token>'.",
            )
        token = authorization[7:].strip()
        if not token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Bearer token cannot be empty.",
            )

        if token in config.ADMIN_TOKENS or (
            config.ENVIRONMENT != "production" and token.lower().startswith("admin")
        ):
            return UserRole.ADMIN

        if token in config.ANALYST_TOKENS or (
            config.ENVIRONMENT != "production" and token.lower().startswith("analyst")
        ):
            return UserRole.ANALYST

        # If it matches the user's active session token:
        if user:
            if auth_svc.requires_password_change(user.user_id):
                return UserRole.PUBLIC
            role_clean = user.role.lower()
            if role_clean == "admin":
                return UserRole.ADMIN
            if role_clean == "analyst":
                return UserRole.ANALYST
            return UserRole.VIEWER

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authorization token.",
        )

    # 2. Authenticated User Session (Cookie)
    if user:
        if auth_svc.requires_password_change(user.user_id):
            return UserRole.PUBLIC
        role_clean = user.role.lower()
        if role_clean == "admin":
            return UserRole.ADMIN
        if role_clean == "analyst":
            return UserRole.ANALYST
        return UserRole.VIEWER

    # 3. API Key Verification
    if x_api_key is not None:
        key = x_api_key.strip()
        if key in config.ADMIN_TOKENS or (
            config.ENVIRONMENT != "production" and key.lower().startswith("admin")
        ):
            return UserRole.ADMIN

        if key in config.ANALYST_TOKENS or (
            config.ENVIRONMENT != "production" and key.lower().startswith("analyst")
        ):
            return UserRole.ANALYST

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key.",
        )

    # 4. Test / Development Role Header Override
    if x_traceproof_role and config.ALLOW_ROLE_HEADER_OVERRIDE:
        role_clean = x_traceproof_role.strip().lower()
        if role_clean == "admin":
            return UserRole.ADMIN
        if role_clean == "analyst":
            return UserRole.ANALYST

    return UserRole.PUBLIC


def require_analyst_permission(
    role: UserRole = Depends(get_current_user_role),
    user: Optional[User] = Depends(get_current_user),
    auth_svc: AuthService = Depends(get_auth_service),
) -> UserRole:
    """Ensure caller has at least analyst privileges.

    If in public demo mode or authentication is unverified, unrestricted writes
    are blocked with HTTP 403 Forbidden.
    """
    if user and auth_svc.requires_password_change(user.user_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Temporary bootstrap password change required before accessing operational features.",
        )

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
    user: Optional[User] = Depends(get_current_user),
    auth_svc: AuthService = Depends(get_auth_service),
) -> UserRole:
    """Ensure caller has administrator privileges."""
    if user and auth_svc.requires_password_change(user.user_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Temporary bootstrap password change required before accessing administrative features.",
        )

    if config.ALLOW_ANONYMOUS_WRITES and role == UserRole.PUBLIC:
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


def get_triage_service(repo: EventRepository = Depends(get_repo)) -> SOCTriageService:
    """Provide SOCTriageService instance."""
    return SOCTriageService(repo)


def get_timeline_service(repo: EventRepository = Depends(get_repo)) -> TimelineService:
    """Provide TimelineService instance."""
    return TimelineService(repo)


def get_report_generator(repo: EventRepository = Depends(get_repo)) -> IncidentReportGenerator:
    """Provide IncidentReportGenerator instance."""
    return IncidentReportGenerator(repo)


# =====================================================================
# Explicit Public API Allowlist
# All operations not matching this allowlist require authentication/authorization
# =====================================================================
PUBLIC_ALLOWLIST_ROUTES = {
    ("GET", "/api/v1/health"),
    ("GET", "/api/v1/overview/summary"),
    ("GET", "/api/v1/alerts"),
    ("GET", "/api/v1/alerts/{alert_id}"),
    ("GET", "/api/v1/alerts/{alert_id}/history"),
    ("GET", "/api/v1/cases"),
    ("GET", "/api/v1/cases/{case_id}"),
    ("GET", "/api/v1/cases/{case_id}/timeline"),
    ("GET", "/api/v1/cases/{case_id}/notes"),
    ("GET", "/api/v1/cases/{case_id}/report"),
    ("GET", "/api/v1/detections"),
    ("POST", "/api/v1/detections/validate"),
    ("GET", "/api/v1/sources"),
    ("GET", "/api/v1/sources/{source_id}/runs"),
    ("GET", "/api/v1/playbooks"),
    ("GET", "/api/v1/playbooks/{playbook_id}"),
    ("POST", "/api/v1/auth/login"),
    ("POST", "/api/v1/auth/register"),
    ("POST", "/api/v1/auth/logout"),
    ("GET", "/api/v1/auth/me"),
    ("GET", "/api/v1/auth/bootstrap-status"),
    ("GET", "/api/v1/collector/status"),
    ("GET", "/api/v1/collector/activity"),
    ("GET", "/api/v1/collector/permissions/info"),
    ("POST", "/api/v1/collector/poll"),
}

