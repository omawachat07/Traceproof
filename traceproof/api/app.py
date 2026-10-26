"""TraceProof FastAPI application entrypoint."""

from pathlib import Path
from typing import Optional
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from traceproof.api.config import config
from traceproof.api.routes import (
    alerts,
    cases,
    detections,
    health,
    overview,
    playbooks,
    sources,
)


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
        docs_url="/docs",
        redoc_url="/redoc",
    )

    # CORS configuration for local development UI
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Register API v1 routes
    prefix = config.API_PREFIX
    app.include_router(health.router, prefix=prefix)
    app.include_router(overview.router, prefix=prefix)
    app.include_router(alerts.router, prefix=prefix)
    app.include_router(cases.router, prefix=prefix)
    app.include_router(detections.router, prefix=prefix)
    app.include_router(sources.router, prefix=prefix)
    app.include_router(playbooks.router, prefix=prefix)

    return app


# Default app instance for uvicorn
app = create_app()
