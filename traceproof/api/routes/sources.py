"""Telemetry source registry and ingestion health API endpoints."""

import json
from pathlib import Path
import tempfile
from typing import List, Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status

from traceproof.api.config import config
from traceproof.api.deps import (
    get_current_user_role,
    get_repo,
    require_admin_permission,
    require_analyst_permission,
    UserRole,
)
from traceproof.api.schemas import (
    IngestFileResponse,
    IngestionRunItem,
    SourceItem,
    SourceRegisterRequest,
)
from traceproof.detections.engine import DetectionEngine
from traceproof.storage.repository import EventRepository

router = APIRouter(prefix="/sources", tags=["Telemetry Sources"])

MAX_UPLOAD_SIZE = 5 * 1024 * 1024  # 5 MB
ALLOWED_EXTENSIONS = {".json", ".jsonl"}

SAMPLE_PRESETS = {
    "auth_bruteforce": Path("data/samples/auth_bruteforce_sample.json"),
    "password_spray": Path("data/samples/password_spray_sample.json"),
    "distributed_auth": Path("data/samples/distributed_auth_sample.json"),
    "process_execution": Path("data/samples/process_execution_sample.json"),
}


@router.get("", response_model=List[SourceItem])
def list_sources(repo: EventRepository = Depends(get_repo)) -> List[SourceItem]:
    """List all registered log and telemetry sources."""
    sources = repo.list_sources()
    return [
        SourceItem(
            source_id=s.source_id,
            source_name=s.name,
            source_type=s.source_type,
            format=s.format,
            description=s.description,
            most_recent_status=s.most_recent_status,
            registered_at=s.registered_at.isoformat(),
            last_ingested_at=s.last_ingested_at.isoformat() if s.last_ingested_at else None,
        )
        for s in sources
    ]


@router.post("", response_model=SourceItem, status_code=status.HTTP_201_CREATED)
def register_source(
    payload: SourceRegisterRequest,
    _role: UserRole = Depends(require_admin_permission),
    repo: EventRepository = Depends(get_repo),
) -> SourceItem:
    """Register a new telemetry log source."""
    # Check if exists
    existing = repo.get_source(payload.source_id)
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Source ID '{payload.source_id}' already registered.",
        )

    try:
        source = repo.register_source(
            source_id=payload.source_id,
            name=payload.source_name,
            source_type=payload.source_type,
            format=payload.format,
            description=payload.description or "",
        )
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    return SourceItem(
        source_id=source.source_id,
        source_name=source.name,
        source_type=source.source_type,
        format=source.format,
        description=source.description,
        most_recent_status=source.most_recent_status,
        registered_at=source.registered_at.isoformat(),
        last_ingested_at=source.last_ingested_at.isoformat() if source.last_ingested_at else None,
    )


@router.get("/runs/all", response_model=List[IngestionRunItem])
def list_all_ingestion_runs(
    limit: int = Query(100, ge=1, le=200),
    repo: EventRepository = Depends(get_repo),
) -> List[IngestionRunItem]:
    """List recent ingestion runs across all log sources."""
    runs = repo.list_ingestion_runs(source_id=None, limit=limit)
    return [
        IngestionRunItem(
            run_id=r.run_id,
            source_id=r.source_id,
            file_path=Path(r.source_path).name if r.source_path else "",
            accepted_count=r.accepted_count,
            duplicates_count=r.duplicate_count,
            malformed_count=r.malformed_count,
            status=r.status,
            error_message=r.error_summary,
            started_at=r.started_at.isoformat(),
            completed_at=r.completed_at.isoformat() if r.completed_at else None,
            duration_ms=(
                round((r.completed_at - r.started_at).total_seconds() * 1000, 2)
                if r.completed_at
                else None
            ),
        )
        for r in runs
    ]


@router.get("/{source_id}/runs", response_model=List[IngestionRunItem])
def list_source_runs(
    source_id: str,
    limit: int = Query(50, ge=1, le=200),
    repo: EventRepository = Depends(get_repo),
) -> List[IngestionRunItem]:
    """List ingestion runs and telemetry metrics for a source."""
    source = repo.get_source(source_id)
    if not source:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Source '{source_id}' not found.",
        )

    runs = repo.list_ingestion_runs(source_id=source_id, limit=limit)
    return [
        IngestionRunItem(
            run_id=r.run_id,
            source_id=r.source_id,
            file_path=Path(r.source_path).name if r.source_path else "",
            accepted_count=r.accepted_count,
            duplicates_count=r.duplicate_count,
            malformed_count=r.malformed_count,
            status=r.status,
            error_message=r.error_summary,
            started_at=r.started_at.isoformat(),
            completed_at=r.completed_at.isoformat() if r.completed_at else None,
            duration_ms=(
                round((r.completed_at - r.started_at).total_seconds() * 1000, 2)
                if r.completed_at
                else None
            ),
        )
        for r in runs
    ]


@router.post("/{source_id}/ingest", response_model=IngestFileResponse)
def ingest_source_telemetry(
    source_id: str,
    sample_preset: Optional[str] = Form(None),
    file: Optional[UploadFile] = File(None),
    role: UserRole = Depends(get_current_user_role),
    repo: EventRepository = Depends(get_repo),
) -> IngestFileResponse:
    """Ingest telemetry for a source (either via uploaded file or documented synthetic preset).

    Enforces file-size limits, format validation, and runs detection engine.
    Predefined synthetic presets can be ingested in demo mode by public visitors.
    Operational file uploads strictly require analyst or admin credentials.
    """
    # 1. Operational file uploads require analyst or admin role
    if file is not None:
        if not config.ALLOW_ANONYMOUS_WRITES and role not in (UserRole.ANALYST, UserRole.ADMIN):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Write operation prohibited in public demo mode. "
                    "Operational file upload mutations require an authorized analyst or admin credential. "
                    "See docs/SECURITY_CONTROLS.md for missing controls documentation."
                ),
            )

    # 2. Ingestion without sample_preset or file
    if not sample_preset and not file:
        if not config.ALLOW_ANONYMOUS_WRITES and role not in (UserRole.ANALYST, UserRole.ADMIN):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Write operation prohibited in public demo mode. "
                    "Operational mutations require an authorized analyst or admin credential. "
                    "See docs/SECURITY_CONTROLS.md for missing controls documentation."
                ),
            )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Either 'sample_preset' or 'file' upload must be provided.",
        )

    source = repo.get_source(source_id)
    if not source:
        # Default demo sources auto-registered if loading standard demo sample presets
        default_demo_sources = {
            "auth-collector-01": ("Authentication Collector", "auth", "json", "Synthetic authentication telemetry collector"),
            "endpoint-edr-01": ("Endpoint EDR Sensor", "edr", "json", "Synthetic process execution telemetry collector"),
            "network-proxy-01": ("Network Proxy Collector", "proxy", "json", "Synthetic network traffic telemetry collector"),
        }
        if sample_preset and source_id in default_demo_sources:
            s_name, s_type, s_fmt, s_desc = default_demo_sources[source_id]
            repo.register_source(source_id, s_name, s_type, s_fmt, s_desc)
            source = repo.get_source(source_id)
        else:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Source '{source_id}' not found.",
            )

    temp_path: Optional[Path] = None
    target_file_path: Path

    if sample_preset:
        if sample_preset not in SAMPLE_PRESETS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown sample preset '{sample_preset}'. Available: {list(SAMPLE_PRESETS.keys())}",
            )
        target_file_path = SAMPLE_PRESETS[sample_preset]
        if not target_file_path.exists():
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Preset file '{target_file_path}' does not exist on server.",
            )
    elif file:
        raw_name = Path(file.filename or "upload.json").name
        ext = Path(raw_name).suffix.lower()
        if ext not in ALLOWED_EXTENSIONS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid file extension '{ext}'. Allowed extensions: {list(ALLOWED_EXTENSIONS)}",
            )

        # Stream upload in 64KB chunks up to MAX_UPLOAD_SIZE to prevent memory exhaustion DoS
        chunk_size = 64 * 1024
        total_size = 0
        with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tf:
            temp_path = Path(tf.name)
            while True:
                chunk = file.file.read(chunk_size)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > config.MAX_UPLOAD_SIZE:
                    tf.close()
                    if temp_path.exists():
                        try:
                            temp_path.unlink()
                        except Exception:
                            pass
                    temp_path = None
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail=f"File exceeds maximum upload limit of 5 MB ({total_size} bytes streamed).",
                    )
                tf.write(chunk)
        target_file_path = temp_path
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Either 'sample_preset' or 'file' upload must be provided.",
        )

    try:
        run_record = repo.ingest_file_with_telemetry(
            file_path=target_file_path,
            source_id=source_id,
            display_name=raw_name if file else None,
        )

        accepted = run_record.accepted_count
        dups = run_record.duplicate_count
        malformed = run_record.malformed_count

        # Run detection engine on stored events
        events = repo.get_events()
        engine = DetectionEngine()
        alerts = engine.evaluate(events)

        new_alerts = 0
        for alert in alerts:
            if repo.save_alert(alert):
                new_alerts += 1

        return IngestFileResponse(
            success=True,
            source_id=source_id,
            run_id=run_record.run_id,
            accepted_count=accepted,
            duplicates_count=dups,
            malformed_count=malformed,
            alerts_generated=new_alerts,
            message=(
                f"Ingestion run completed: {accepted} accepted, {dups} duplicates skipped, "
                f"{malformed} malformed dropped. Generated {new_alerts} new alert(s)."
            ),
        )
    finally:
        if temp_path and temp_path.exists():
            try:
                temp_path.unlink()
            except Exception:
                pass
