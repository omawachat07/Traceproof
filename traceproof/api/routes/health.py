"""Health check and platform status endpoint."""

from datetime import datetime, timezone
from pathlib import Path
from fastapi import APIRouter, Depends

from traceproof.api.config import config
from traceproof.api.deps import get_current_user_role, get_db_path, UserRole
from traceproof.api.schemas import HealthResponse

router = APIRouter(prefix="/health", tags=["Health"])


@router.get("", response_model=HealthResponse)
def get_health(
    db_path: Path = Depends(get_db_path),
    role: UserRole = Depends(get_current_user_role),
) -> HealthResponse:
    """Return backend operational status, version, and database target."""
    target_label = "isolated_demo" if role in (UserRole.PUBLIC, UserRole.VIEWER) else "operational_repository"
    return HealthResponse(
        status="healthy",
        version=config.API_VERSION,
        database_target=target_label,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )
