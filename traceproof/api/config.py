"""Configuration settings for TraceProof FastAPI backend."""

import os
from pathlib import Path
from typing import List


class APIConfig:
    """TraceProof API configuration."""

    API_TITLE: str = "TraceProof SOC Operations & Detection Platform API"
    API_VERSION: str = "1.0.0"
    API_PREFIX: str = "/api/v1"

    # Database configuration: defaults to traceproof.db in workspace root
    DB_PATH: Path = Path(os.environ.get("TRACEPROOF_DB_PATH", "traceproof.db"))

    # Explicit local development CORS origins
    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:4173",
        "http://127.0.0.1:4173",
    ]


config = APIConfig()
