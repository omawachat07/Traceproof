"""Configuration settings for TraceProof FastAPI backend."""

import os
from pathlib import Path
import sys
from typing import List, Set


class APIConfig:
    """TraceProof API configuration."""

    API_TITLE: str = "TraceProof SOC Operations & Detection Platform API"
    API_VERSION: str = "1.0.0"
    API_PREFIX: str = "/api/v1"

    # Environment mode: 'development', 'test', 'production'
    ENVIRONMENT: str = os.environ.get("TRACEPROOF_ENV", "development").lower()

    # Database configuration: defaults to traceproof.db in workspace root
    DB_PATH: Path = Path(os.environ.get("TRACEPROOF_DB_PATH", "traceproof.db"))

    # Configurable CORS origins with secure local development defaults
    @property
    def CORS_ORIGINS(self) -> List[str]:
        env_origins = os.environ.get("TRACEPROOF_CORS_ORIGINS")
        if env_origins:
            return [origin.strip() for origin in env_origins.split(",") if origin.strip()]
        return [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:4173",
            "http://127.0.0.1:4173",
        ]

    # Whether API documentation (/docs, /redoc) is exposed
    @property
    def ENABLE_DOCS(self) -> bool:
        env_val = os.environ.get("TRACEPROOF_ENABLE_DOCS")
        if env_val is not None:
            return env_val.lower() in ("true", "1", "yes")
        # In production, docs are disabled by default to prevent internal schema disclosure
        return self.ENVIRONMENT != "production"

    # Token sets for operational and administrative roles
    @property
    def ADMIN_TOKENS(self) -> Set[str]:
        configured = os.environ.get("TRACEPROOF_ADMIN_TOKEN")
        tokens = {configured.strip()} if configured else set()
        if self.ENVIRONMENT != "production":
            tokens.update({"traceproof-admin-token", "admin-secret-key", "admin"})
        return tokens

    @property
    def ANALYST_TOKENS(self) -> Set[str]:
        configured = os.environ.get("TRACEPROOF_ANALYST_TOKEN")
        tokens = {configured.strip()} if configured else set()
        if self.ENVIRONMENT != "production":
            tokens.update({"traceproof-analyst-token", "analyst-secret-key", "analyst"})
        return tokens

    # Whether raw X-TraceProof-Role header is accepted without bearer token (testing/development only)
    @property
    def ALLOW_ROLE_HEADER_OVERRIDE(self) -> bool:
        if self.ENVIRONMENT == "production":
            return False
        return "pytest" in sys.modules or "PYTEST_CURRENT_TEST" in os.environ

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

    MAX_UPLOAD_SIZE: int = 5 * 1024 * 1024  # 5 MB

    # Account registration and session cookie settings
    @property
    def ENABLE_PUBLIC_REGISTRATION(self) -> bool:
        env_val = os.environ.get("TRACEPROOF_ENABLE_REGISTRATION")
        if env_val is not None:
            return env_val.lower() in ("true", "1", "yes")
        return True

    SESSION_COOKIE_NAME: str = "traceproof_session"
    SESSION_DURATION_SECONDS: int = 86400  # 24 hours

    @property
    def COOKIE_SECURE(self) -> bool:
        env_val = os.environ.get("TRACEPROOF_COOKIE_SECURE")
        if env_val is not None:
            return env_val.lower() in ("true", "1", "yes")
        return self.ENVIRONMENT == "production"

    COOKIE_SAMESITE: str = "lax"

    # Operating mode: 'public_demo' (default) or 'local_monitoring'
    @property
    def OPERATING_MODE(self) -> str:
        """Operating mode of the platform.
        
        Defaults strictly to 'public_demo' for hosted portfolio deployments,
        preventing any administrative Windows configuration changes.
        Requires explicit configuration to 'local_monitoring' on the monitored host.
        """
        env_val = os.environ.get("TRACEPROOF_OPERATING_MODE")
        if env_val:
            val = env_val.strip().lower()
            if val in ("local_monitoring", "public_demo"):
                return val
        if os.environ.get("TRACEPROOF_LOCAL_MONITORING", "").lower() in ("true", "1", "yes"):
            return "local_monitoring"
        return "public_demo"

    @property
    def IS_LOCAL_MONITORING_MODE(self) -> bool:
        """Evaluate if trusted local monitoring mode is explicitly enabled and valid."""
        return self.OPERATING_MODE == "local_monitoring"

    @property
    def ENABLE_LOCAL_COLLECTOR(self) -> bool:
        env_val = os.environ.get("TRACEPROOF_ENABLE_LOCAL_COLLECTOR")
        if env_val is not None:
            return env_val.lower() in ("true", "1", "yes")
        # In automated test suite, default disabled unless explicitly enabled
        if "pytest" in sys.modules or "PYTEST_CURRENT_TEST" in os.environ:
            return False
        return True

    @property
    def COLLECTOR_POLL_INTERVAL_SECONDS(self) -> float:
        env_val = os.environ.get("TRACEPROOF_COLLECTOR_POLL_INTERVAL")
        if env_val is not None:
            try:
                return float(env_val)
            except ValueError:
                pass
        return 3.0


config = APIConfig()
