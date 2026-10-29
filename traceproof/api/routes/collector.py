"""Local Windows Event Log collector API endpoints."""

from datetime import datetime, timezone
from typing import Any, Dict, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from traceproof.api.config import config
from traceproof.api.deps import (
    get_auth_service,
    get_current_user,
    get_current_user_role,
    get_repo,
    require_admin_permission,
    require_analyst_permission,
    User,
    UserRole,
)
from traceproof.api.schemas import (
    ChannelPermissionApplyRequest,
    ChannelPermissionCancelRequest,
    ChannelPermissionTokenRequest,
)
from traceproof.auth.service import AuthService, AuthenticationFailedError, AccountLockedError
from traceproof.collector.manager import get_collector_manager
from traceproof.collector.permissions import (
    execute_uac_remediation,
    get_permission_token_manager,
    get_remediation_info,
    validate_local_monitoring_environment,
    SUPPORTED_REMEDIATIONS,
)
from traceproof.storage.repository import EventRepository

router = APIRouter(prefix="/collector", tags=["Local Collector"])


@router.get("/status")
def get_collector_status(
    request: Request,
    repo: EventRepository = Depends(get_repo),
) -> Dict[str, Any]:
    """Retrieve health, channel access, watermarks, and permission diagnostics for the local collector."""
    manager = get_collector_manager(db_path=repo.db_path if hasattr(repo, "db_path") else None)
    client_ip = request.client.host if request.client else "unknown"
    status_data = manager.get_status(repo)
    is_eligible, disabled_reason = validate_local_monitoring_environment(client_ip, repo)
    status_data["operating_mode"] = config.OPERATING_MODE
    status_data["can_configure_permissions"] = is_eligible
    status_data["remediation_disabled_reason"] = disabled_reason if not is_eligible else None
    return status_data


@router.get("/activity")
def get_collector_activity(
    repo: EventRepository = Depends(get_repo),
) -> Dict[str, Any]:
    """Retrieve genuine time-series event activity from persisted events."""
    cursor = repo.conn.cursor()
    cursor.execute(
        """
        SELECT 
            substr(timestamp, 1, 16) as time_bucket,
            COUNT(*) as event_count,
            SUM(CASE WHEN event_id LIKE 'win-%' THEN 1 ELSE 0 END) as win_count
        FROM events
        GROUP BY time_bucket
        ORDER BY time_bucket DESC
        LIMIT 30;
        """
    )
    rows = cursor.fetchall()

    cursor.execute("SELECT COUNT(*) FROM events WHERE event_id LIKE 'win-%';")
    total_windows_events = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM events;")
    total_events = cursor.fetchone()[0]

    buckets = []
    for r in reversed(rows):
        tb = r["time_bucket"]
        # Convert YYYY-MM-DDTHH:MM to ISO string
        iso_str = tb + ":00Z" if len(tb) == 16 else tb
        buckets.append({
            "timestamp": iso_str,
            "count": r["event_count"],
            "windows_count": r["win_count"],
        })

    return {
        "total_events": total_events,
        "total_windows_events": total_windows_events,
        "buckets": buckets,
    }


@router.post("/poll")
def poll_collector_now(
    request: Request,
    repo: EventRepository = Depends(get_repo),
) -> Dict[str, Any]:
    """Trigger an immediate synchronous collection cycle across monitored channels.
    
    Guarded to loopback interface only to prevent remote denial of service.
    """
    client_ip = request.client.host if request.client else "unknown"
    if client_ip not in ("127.0.0.1", "::1", "localhost", "testclient"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Collector operations restricted to local loopback interface.",
        )
    manager = get_collector_manager(db_path=repo.db_path if hasattr(repo, "db_path") else None)
    result = manager.poll_now(repo)
    return {
        "success": True,
        "cycle_result": result,
        "status": manager.get_status(repo),
    }


@router.post("/start")
def start_collector(
    role: UserRole = Depends(require_analyst_permission),
    repo: EventRepository = Depends(get_repo),
) -> Dict[str, Any]:
    """Start the automatic background collector loop."""
    manager = get_collector_manager(db_path=repo.db_path if hasattr(repo, "db_path") else None)
    started = manager.start()
    return {
        "success": started,
        "is_running": manager.is_running,
        "message": "Local event collector background loop started.",
        "status": manager.get_status(repo),
    }


@router.post("/stop")
def stop_collector(
    role: UserRole = Depends(require_analyst_permission),
    repo: EventRepository = Depends(get_repo),
) -> Dict[str, Any]:
    """Safely stop the automatic background collector loop."""
    manager = get_collector_manager(db_path=repo.db_path if hasattr(repo, "db_path") else None)
    stopped = manager.stop()
    return {
        "success": stopped,
        "is_running": manager.is_running,
        "message": "Local event collector background loop stopped.",
        "status": manager.get_status(repo),
    }


# =============================================================================
# OPTIONAL WINDOWS EVENT LOG PERMISSION SETUP
# =============================================================================

@router.get("/permissions/info")
def get_channel_permission_info(
    request: Request,
    channel: str = Query(..., description="Target Windows Event Log channel name"),
    repo: EventRepository = Depends(get_repo),
) -> Dict[str, Any]:
    """Retrieve educational instructions, reason, impact, rollback guidance, and mode diagnostics."""
    client_ip = request.client.host if request.client else "unknown"
    info = get_remediation_info(channel, client_ip=client_ip, repo=repo)
    if not info:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Permission remediation metadata not configured for channel '{channel}'.",
        )
    return info


@router.post("/permissions/token")
def request_permission_confirmation_token(
    request: Request,
    payload: ChannelPermissionTokenRequest,
    repo: EventRepository = Depends(get_repo),
    auth_svc: AuthService = Depends(get_auth_service),
    session_user: Optional[User] = Depends(get_current_user),
    session_role: UserRole = Depends(get_current_user_role),
) -> Dict[str, Any]:
    """Generate a single-use, short-lived (60s) confirmation token for an audited permission setup action.
    
    Security controls:
    1. Operating mode check: strictly requires trusted 'local_monitoring' mode.
    2. Local loopback check: caller must be 127.0.0.1 / ::1 / localhost.
    3. Channel check: strictly allowlisted channels ('Security').
    4. Administrator Authentication:
       - If admin_username and admin_password are provided (in-app challenge), validates
         credentials against AuthService, verifies role='admin', active status, and that
         password change is not required.
       - If credentials are not in payload, requires an active, authenticated administrator session.
    5. Anti-CSRF single-use token tied to the verified administrator user_id.
    """
    client_ip = request.client.host if request.client else "unknown"
    if client_ip not in ("127.0.0.1", "::1", "localhost", "testclient"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Privileged permission operations are restricted to the local loopback interface.",
        )

    # 1. Validate Local Monitoring Mode
    is_eligible, disabled_reason = validate_local_monitoring_environment(client_ip, repo)
    if not is_eligible:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=disabled_reason or "Local monitoring mode is required for permission configuration.",
        )

    # 2. Check channel allowlist
    info = get_remediation_info(payload.channel_name, client_ip=client_ip, repo=repo)
    if not info:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Channel '{payload.channel_name}' is not in the supported remediation allowlist.",
        )

    # 3. Authenticate TraceProof Administrator
    authorized_admin: Optional[User] = None

    if payload.admin_password is not None:
        ident = (payload.admin_username or "").strip()
        if not ident or not payload.admin_password:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Administrator username and password required.",
            )
        try:
            user = auth_svc.authenticate(ident, payload.admin_password, client_ip)
        except AuthenticationFailedError:
            repo.log_security_audit(
                event_type="collector_permission_auth_failed",
                actor=ident,
                ip_address=client_ip,
                details={"channel_name": payload.channel_name, "reason": "Invalid credentials"},
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid administrator username or password.",
            )
        except AccountLockedError as e:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=str(e),
            )

        if user.role != "admin":
            repo.log_security_audit(
                event_type="collector_permission_auth_failed",
                actor=user.username,
                user_id=user.user_id,
                ip_address=client_ip,
                details={"channel_name": payload.channel_name, "reason": f"Insufficient role: {user.role}"},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is not authorized to configure system permissions. TraceProof administrator role required.",
            )

        if not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Administrator account is inactive.",
            )

        if auth_svc.requires_password_change(user.user_id):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Administrator must change temporary bootstrap password before authorizing system changes.",
            )

        authorized_admin = user
    else:
        # Fallback to existing active administrator session
        if not session_user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Administrator credentials required to authorize Windows log permissions.",
            )
        if session_role != UserRole.ADMIN:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is not authorized to configure system permissions. Administrator role required.",
            )
        if auth_svc.requires_password_change(session_user.user_id):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Administrator must change temporary bootstrap password before authorizing system changes.",
            )
        authorized_admin = session_user

    # Record authorization audit entry
    repo.log_security_audit(
        event_type="collector_permission_admin_authorized",
        actor=authorized_admin.username,
        user_id=authorized_admin.user_id,
        ip_address=client_ip,
        details={"channel_name": payload.channel_name, "action_id": info["action_id"]},
    )

    token_mgr = get_permission_token_manager()
    token = token_mgr.generate_token(payload.channel_name, info["action_id"], authorized_admin.user_id)

    return {
        "token": token,
        "expires_in_seconds": token_mgr.token_ttl,
        "channel_name": payload.channel_name,
        "action_id": info["action_id"],
        "info": info,
        "authorized_admin": authorized_admin.username,
    }


@router.post("/permissions/apply")
def apply_channel_permission_remediation(
    request: Request,
    payload: ChannelPermissionApplyRequest,
    repo: EventRepository = Depends(get_repo),
    user: Optional[User] = Depends(get_current_user),
) -> Dict[str, Any]:
    """Execute fixed local remediation with Windows UAC elevation.
    
    Validates anti-CSRF single-use confirmation token, rejects arbitrary commands,
    records an administrative audit entry, and probes channel status.
    """
    client_ip = request.client.host if request.client else "unknown"
    if client_ip not in ("127.0.0.1", "::1", "localhost", "testclient"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Privileged permission operations are restricted to the local loopback interface.",
        )

    # Local Monitoring Mode validation
    is_eligible, disabled_reason = validate_local_monitoring_environment(client_ip, repo)
    if not is_eligible:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=disabled_reason or "Local monitoring mode is required for permission configuration.",
        )

    token_mgr = get_permission_token_manager()
    with token_mgr._lock:
        if payload.confirmation_token not in token_mgr._tokens:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or expired confirmation token.",
            )
        entry = token_mgr._tokens.pop(payload.confirmation_token)
        now = datetime.now(timezone.utc).timestamp()
        if now > entry["expires_at"]:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Confirmation token has expired. Please re-authenticate.",
            )
        if entry["channel_name"] != payload.channel_name:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Token channel mismatch.",
            )
        action_id = entry["action_id"]
        authorized_user_id = entry["user_id"]

    # Check if channel is in supported allowlist
    info = get_remediation_info(payload.channel_name, client_ip=client_ip, repo=repo)
    if not info:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Channel '{payload.channel_name}' is not in the supported remediation allowlist.",
        )

    # Probing current channel status
    mock_runner = getattr(request.app.state, "mock_remediation_runner", None)
    manager = get_collector_manager(db_path=repo.db_path if hasattr(repo, "db_path") else None)
    current_probe = manager.collector.probe_channel(payload.channel_name)
    if current_probe.get("status") == "HEALTHY" and mock_runner is None:
        return {
            "success": True,
            "channel_name": payload.channel_name,
            "action_taken": "No change needed",
            "group_member": True,
            "channel_accessible": True,
            "message": f"Channel '{payload.channel_name}' is already accessible and healthy. Windows permissions were not modified.",
        }

    # Execute audited local remediation helper
    mock_runner = getattr(request.app.state, "mock_remediation_runner", None)
    result = execute_uac_remediation(
        channel_name=payload.channel_name,
        action_id=action_id or info["action_id"],
        mock_runner=mock_runner,
    )

    # Re-probe channel
    new_probe = manager.collector.probe_channel(payload.channel_name)
    result["channel_accessible"] = new_probe.get("accessible", False)
    result["channel_status"] = new_probe.get("status", "UNKNOWN")

    # Record administrative change in audit trail
    repo.log_security_audit(
        event_type="collector_permission_remediation",
        actor=user.username if user else "admin_authorized",
        user_id=authorized_user_id,
        ip_address=client_ip,
        details={
            "channel_name": payload.channel_name,
            "action_id": action_id,
            "success": result.get("success", False),
            "cancelled": result.get("cancelled", False),
            "message": result.get("message"),
            "channel_accessible": result.get("channel_accessible"),
        },
    )

    return result


@router.post("/permissions/cancel")
def cancel_channel_permission_remediation(
    payload: ChannelPermissionCancelRequest,
) -> Dict[str, Any]:
    """Cancel a pending permission confirmation token, leaving Windows untouched."""
    token_mgr = get_permission_token_manager()
    token_mgr.cancel_token(payload.confirmation_token)
    return {
        "cancelled": True,
        "message": "Permission configuration cancelled. Windows configuration was left unchanged.",
    }
