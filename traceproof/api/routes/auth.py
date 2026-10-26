"""Authentication, account management, and session control REST API endpoints."""

from typing import List, Optional
from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status

from traceproof.api.config import config
from traceproof.api.deps import (
    get_auth_service,
    get_current_session,
    get_current_user,
    require_admin_permission,
    require_authenticated_user,
    UserRole,
)
from traceproof.api.schemas import (
    AuthStatusResponse,
    BootstrapStatusResponse,
    PasswordChangeRequest,
    SessionItem,
    UserLoginRequest,
    UserProfileResponse,
    UserProfileUpdateRequest,
    UserRegisterRequest,
    UserRoleUpdateRequest,
)
from traceproof.auth.models import User, UserSession
from traceproof.auth.service import (
    AccountLockedError,
    AuthError,
    AuthService,
    AuthenticationFailedError,
    InvalidIdentifierError,
    UserAlreadyExistsError,
    WeakPasswordError,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _user_to_profile(u: User, auth_svc: Optional[AuthService] = None) -> UserProfileResponse:
    req_pw = auth_svc.requires_password_change(u.user_id) if auth_svc else False
    return UserProfileResponse(
        user_id=u.user_id,
        username=u.username,
        email=u.email,
        display_name=u.display_name,
        role=u.role,
        is_active=u.is_active,
        created_at=u.created_at.isoformat(),
        updated_at=u.updated_at.isoformat(),
        requires_password_change=req_pw,
    )


def _set_session_cookie(response: Response, session_id: str) -> None:
    response.set_cookie(
        key=config.SESSION_COOKIE_NAME,
        value=session_id,
        httponly=True,
        secure=config.COOKIE_SECURE,
        samesite=config.COOKIE_SAMESITE,
        max_age=config.SESSION_DURATION_SECONDS,
        path="/",
    )


def _clear_session_cookie(response: Response) -> None:
    response.delete_cookie(
        key=config.SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=config.COOKIE_SECURE,
        samesite=config.COOKIE_SAMESITE,
    )


@router.get("/bootstrap-status", response_model=BootstrapStatusResponse)
def get_bootstrap_status(
    request: Request,
    auth_svc: AuthService = Depends(get_auth_service),
) -> BootstrapStatusResponse:
    """Return whether initial bootstrap admin credentials are active on this local instance.

    Security Boundary: Accessible strictly from the local loopback interface (127.0.0.1 / ::1).
    Remote network requests are forbidden to prevent exposure of bootstrap credentials.
    """
    client_ip = request.client.host if request.client else "127.0.0.1"
    if client_ip not in ("127.0.0.1", "::1", "localhost", "testclient"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bootstrap credentials can only be queried from the local host (127.0.0.1).",
        )
    data = auth_svc.get_bootstrap_status()
    return BootstrapStatusResponse(**data)


@router.post("/register", response_model=UserProfileResponse, status_code=status.HTTP_201_CREATED)
def register_account(
    payload: UserRegisterRequest,
    request: Request,
    response: Response,
    auth_svc: AuthService = Depends(get_auth_service),
) -> UserProfileResponse:
    """Register a new account when public registration is enabled.
    
    Assigns least-privileged 'viewer' role by default. Never grants operational roles automatically.
    Operational roles require a separate administrative authorization workflow.
    Sets secure HttpOnly session cookie automatically on successful creation.
    """
    if not config.ENABLE_PUBLIC_REGISTRATION:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public registration is currently disabled by security policy.",
        )

    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")

    try:
        user = auth_svc.register_user(
            username=payload.username,
            email=payload.email,
            password=payload.password,
            display_name=payload.display_name or payload.username,
            role="viewer",
            ip_address=client_ip,
            is_self_registration=True,
        )
    except UserAlreadyExistsError as e:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(e))
    except (WeakPasswordError, InvalidIdentifierError) as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    # Automatic initial session creation
    session = auth_svc.create_session(
        user_id=user.user_id,
        ip_address=client_ip,
        user_agent=user_agent,
        duration_seconds=config.SESSION_DURATION_SECONDS,
    )
    _set_session_cookie(response, session.session_id)

    return _user_to_profile(user)


@router.post("/login", response_model=UserProfileResponse)
def login_account(
    payload: UserLoginRequest,
    request: Request,
    response: Response,
    auth_svc: AuthService = Depends(get_auth_service),
) -> UserProfileResponse:
    """Authenticate with username or email, issuing a secure session cookie."""
    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")

    try:
        user = auth_svc.authenticate(
            identifier=payload.username_or_email,
            password=payload.password,
            ip_address=client_ip,
        )
    except AccountLockedError as e:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(e),
        )
    except AuthenticationFailedError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password.",
        )

    # Issue secure session
    session = auth_svc.create_session(
        user_id=user.user_id,
        ip_address=client_ip,
        user_agent=user_agent,
        duration_seconds=config.SESSION_DURATION_SECONDS,
    )
    _set_session_cookie(response, session.session_id)

    return _user_to_profile(user, auth_svc)


@router.post("/logout")
def logout_account(
    response: Response,
    session: Optional[UserSession] = Depends(get_current_session),
    auth_svc: AuthService = Depends(get_auth_service),
):
    """Invalidate current session and clear browser session cookie."""
    if session:
        auth_svc.revoke_session(session.session_id)
    _clear_session_cookie(response)
    return {"success": True, "message": "Signed out successfully."}


@router.get("/me", response_model=AuthStatusResponse)
def get_auth_status(
    user: Optional[User] = Depends(get_current_user),
    auth_svc: AuthService = Depends(get_auth_service),
) -> AuthStatusResponse:
    """Return current session state.
    
    Safe for public visitors: returns authenticated=False, role='public' when signed out.
    """
    if not user:
        return AuthStatusResponse(
            authenticated=False,
            role="public",
            user=None,
            registration_enabled=config.ENABLE_PUBLIC_REGISTRATION,
            requires_password_change=False,
        )

    profile = _user_to_profile(user, auth_svc)
    return AuthStatusResponse(
        authenticated=True,
        role=user.role,
        user=profile,
        registration_enabled=config.ENABLE_PUBLIC_REGISTRATION,
        requires_password_change=profile.requires_password_change,
    )


@router.patch("/profile", response_model=UserProfileResponse)
def update_profile(
    payload: UserProfileUpdateRequest,
    user: User = Depends(require_authenticated_user),
    auth_svc: AuthService = Depends(get_auth_service),
) -> UserProfileResponse:
    """Update profile attributes.
    
    Strictly verifies account ownership. Disallows modifying role or permissions.
    """
    try:
        updated = auth_svc.update_profile(
            user_id=user.user_id,
            display_name=payload.display_name,
            email=payload.email,
        )
    except UserAlreadyExistsError as e:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(e))
    except InvalidIdentifierError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    return _user_to_profile(updated)


@router.post("/change-password")
@router.post("/password")
def change_password(
    payload: PasswordChangeRequest,
    user: User = Depends(require_authenticated_user),
    session: Optional[UserSession] = Depends(get_current_session),
    auth_svc: AuthService = Depends(get_auth_service),
):
    """Change account password with current-password verification.
    
    Invalidates other active sessions for this account.
    """
    current_session_id = session.session_id if session else None
    try:
        auth_svc.change_password(
            user_id=user.user_id,
            current_password=payload.current_password,
            new_password=payload.new_password,
            current_session_id=current_session_id,
        )
    except AuthenticationFailedError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect.",
        )
    except WeakPasswordError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )

    return {
        "success": True,
        "message": "Password updated successfully. Other active sessions have been invalidated.",
    }


@router.get("/sessions", response_model=List[SessionItem])
def list_active_sessions(
    user: User = Depends(require_authenticated_user),
    current_session: Optional[UserSession] = Depends(get_current_session),
    auth_svc: AuthService = Depends(get_auth_service),
) -> List[SessionItem]:
    """List active sessions for the authenticated user."""
    sessions = auth_svc.list_user_sessions(user.user_id)
    cur_id = current_session.session_id if current_session else None
    return [
        SessionItem(
            session_id=s.session_id,
            user_id=s.user_id,
            created_at=s.created_at.isoformat(),
            expires_at=s.expires_at.isoformat(),
            last_activity_at=s.last_activity_at.isoformat(),
            ip_address=s.ip_address,
            user_agent=s.user_agent,
            is_current=(s.session_id == cur_id),
        )
        for s in sessions
    ]


@router.delete("/sessions/{session_id}")
def revoke_session(
    session_id: str,
    response: Response,
    user: User = Depends(require_authenticated_user),
    current_session: Optional[UserSession] = Depends(get_current_session),
    auth_svc: AuthService = Depends(get_auth_service),
):
    """Revoke a specific session owned by the authenticated user (IDOR protected)."""
    # Verify session belongs to user
    target_session = auth_svc.get_session(session_id)
    if not target_session or target_session.user_id != user.user_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found.")

    auth_svc.revoke_session(session_id)

    # If user revoked their own current session, clear cookie
    if current_session and current_session.session_id == session_id:
        _clear_session_cookie(response)

    return {"success": True, "message": "Session revoked."}


@router.get("/users", response_model=List[UserProfileResponse])
def list_users(
    _admin: UserRole = Depends(require_admin_permission),
    auth_svc: AuthService = Depends(get_auth_service),
) -> List[UserProfileResponse]:
    """List system accounts (administrative only)."""
    users = auth_svc.list_users()
    return [_user_to_profile(u) for u in users]


@router.patch("/users/{user_id}/role", response_model=UserProfileResponse)
def update_user_role(
    user_id: str,
    payload: UserRoleUpdateRequest,
    admin_user: Optional[User] = Depends(get_current_user),
    _admin_role: UserRole = Depends(require_admin_permission),
    auth_svc: AuthService = Depends(get_auth_service),
) -> UserProfileResponse:
    """Promote or update account role through an authorized administrative workflow."""
    actor_name = admin_user.username if admin_user else "admin"
    try:
        updated = auth_svc.update_user_role(
            user_id=user_id,
            new_role=payload.role,
            actor=actor_name,
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except AuthError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))

    return _user_to_profile(updated)
