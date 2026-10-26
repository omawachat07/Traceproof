"""Health check and platform status endpoint."""

from datetime import datetime, timezone
from pathlib import Path
from fastapi import APIRouter, Depends

from traceproof.api.config import config
from traceproof.api.deps import get_db_path
from traceproof.api.schemas import HealthResponse

router = APIRouter(prefix="/health", tags=["Health"])


@router.get("", response_model=HealthResponse)
def get_health(db_path: Path = Depends(get_db_path)) -> HealthResponse:
    """Return backend operational status, version, and database target."""
    return HealthResponse(
        status="healthy",
        version=config.API_VERSION,
        database_target=db_path.name,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )
