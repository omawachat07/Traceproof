"""TraceProof FastAPI application entrypoint."""

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from traceproof.api.config import config
from traceproof.api.routes import (
    alerts,
    auth,
    cases,
    collector,
    detections,
    health,
    overview,
    playbooks,
    sources,
)
from traceproof.collector import get_collector_manager


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application startup and shutdown lifecycle tasks."""
    collector_mgr = None
    if config.ENABLE_LOCAL_COLLECTOR:
        collector_mgr = get_collector_manager(config.DB_PATH)
        collector_mgr.start()
    try:
        yield
    finally:
        if collector_mgr is not None:
            collector_mgr.stop()


def create_app(db_path: Optional[Path] = None) -> FastAPI:
    """Create and configure TraceProof FastAPI application."""
    if db_path is not None:
        config.DB_PATH = Path(db_path)

    app = FastAPI(
        title=config.API_TITLE,
        version=config.API_VERSION,
        description=(
            "TraceProof SOC Operations, Detection Engineering, Quality Evaluation, "
            "and Incident Investigation REST API."
        ),
        docs_url="/docs" if config.ENABLE_DOCS else None,
        redoc_url="/redoc" if config.ENABLE_DOCS else None,
        openapi_url="/openapi.json" if config.ENABLE_DOCS else None,
        lifespan=lifespan,
    )

    # CORS configuration for local development UI with explicit HTTP methods
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    # Register API v1 routes
    prefix = config.API_PREFIX
    app.include_router(auth.router, prefix=prefix)
    app.include_router(health.router, prefix=prefix)
    app.include_router(overview.router, prefix=prefix)
    app.include_router(alerts.router, prefix=prefix)
    app.include_router(cases.router, prefix=prefix)
    app.include_router(detections.router, prefix=prefix)
    app.include_router(sources.router, prefix=prefix)
    app.include_router(playbooks.router, prefix=prefix)
    app.include_router(collector.router, prefix=prefix)

    return app


# Default app instance for uvicorn
app = create_app()
