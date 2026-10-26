"""FastAPI dependency injection providers."""

from pathlib import Path
from typing import Generator
from fastapi import Depends

from traceproof.api.config import config
from traceproof.investigation.reporting import IncidentReportGenerator
from traceproof.investigation.timeline import TimelineService
from traceproof.soc.triage import SOCTriageService
from traceproof.storage.repository import EventRepository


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
