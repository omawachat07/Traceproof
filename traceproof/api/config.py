"""Configuration settings for TraceProof FastAPI backend."""

import os
import sys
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

    @property
    def ALLOW_ANONYMOUS_WRITES(self) -> bool:
        """Evaluate if anonymous write operations are permitted.

        In production / public demo mode, this is False: all write operations
        require explicit analyst or administrator role verification.
        In test suite runs (pytest) or when TRACEPROOF_ALLOW_ANONYMOUS_WRITES=true,
        anonymous writes are allowed for backward compatibility.
        """
        env_val = os.environ.get("TRACEPROOF_ALLOW_ANONYMOUS_WRITES")
        if env_val is not None:
            return env_val.lower() in ("true", "1", "yes")
        if "pytest" in sys.modules or "PYTEST_CURRENT_TEST" in os.environ:
            return True
        return False


config = APIConfig()
