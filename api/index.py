"""Vercel serverless FastAPI entrypoint for TraceProof Public Demo."""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sys
import tempfile
import threading

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
os.chdir(ROOT_DIR)

# Configure serverless-safe defaults before importing TraceProof modules
os.environ.setdefault("TRACEPROOF_ENABLE_LOCAL_COLLECTOR", "false")
os.environ.setdefault("TRACEPROOF_OPERATING_MODE", "public_demo")
if os.environ.get("VERCEL") == "1":
    os.environ.setdefault("TRACEPROOF_COOKIE_SECURE", "true")

DB_PATH = Path(
    os.environ.get("TRACEPROOF_DB_PATH")
    or str(Path(tempfile.gettempdir()) / "traceproof.db")
)
os.environ["TRACEPROOF_DB_PATH"] = str(DB_PATH)

from fastapi import Request  # noqa: E402
from traceproof.api.app import create_app  # noqa: E402
from traceproof.auth.passwords import hash_password  # noqa: E402
from traceproof.auth.models import UserSession  # noqa: E402
from traceproof.auth.service import AuthService  # noqa: E402
from traceproof.detections.engine import DetectionEngine  # noqa: E402
from traceproof.storage.repository import EventRepository  # noqa: E402

_SEED_LOCK = threading.Lock()
_SESSION_SECRET = (
    os.environ.get("TRACEPROOF_SESSION_SECRET")
    or os.environ.get("VERCEL_DEPLOYMENT_ID")
    or os.environ.get("VERCEL_GIT_COMMIT_SHA")
    or os.environ.get("VERCEL_URL")
    or "traceproof-vercel-public-demo-secret"
).encode("utf-8")


def _sign_session_payload(payload_b64: str) -> str:
    return hmac.new(_SESSION_SECRET, payload_b64.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def _make_stateless_session_id(user_id: str, expires_at: datetime) -> str:
    payload = f"{user_id}|{int(expires_at.timestamp())}|{secrets.token_urlsafe(10)}"
    payload_b64 = base64.urlsafe_b64encode(payload.encode("utf-8")).decode("ascii").rstrip("=")
    sig = _sign_session_payload(payload_b64)
    return f"tpv1.{payload_b64}.{sig}"


def _verify_stateless_session_id(session_id: str):
    if not session_id or not session_id.startswith("tpv1."):
        return None
    parts = session_id.split(".")
    if len(parts) != 3:
        return None
    _, payload_b64, sig = parts
    expected_sig = _sign_session_payload(payload_b64)
    if not hmac.compare_digest(sig, expected_sig):
        return None
    padding = "=" * (-len(payload_b64) % 4)
    try:
        raw = base64.urlsafe_b64decode(payload_b64 + padding).decode("utf-8")
        user_id, exp_str, _nonce = raw.split("|", 2)
        exp_dt = datetime.fromtimestamp(int(exp_str), tz=timezone.utc)
    except Exception:
        return None
    if datetime.now(timezone.utc) >= exp_dt:
        return None
    return user_id, exp_dt


_ORIG_CREATE_SESSION = AuthService.create_session
_ORIG_GET_SESSION = AuthService.get_session


def _vercel_create_session(
    self: AuthService,
    user_id: str,
    ip_address=None,
    user_agent=None,
    duration_seconds: int = 86400,
) -> UserSession:
    now = self._now()
    expires_at = now + timedelta(seconds=duration_seconds)
    session_id = _make_stateless_session_id(user_id, expires_at)

    cursor = self.conn.cursor()
    cursor.execute(
        """
        INSERT INTO sessions (session_id, user_id, created_at, expires_at, last_activity_at, ip_address, user_agent)
        VALUES (?, ?, ?, ?, ?, ?, ?);
        """,
        (
            session_id,
            user_id,
            now.isoformat(),
            expires_at.isoformat(),
            now.isoformat(),
            ip_address,
            user_agent,
        ),
    )
    self.conn.commit()
    return UserSession(
        session_id=session_id,
        user_id=user_id,
        created_at=now,
        expires_at=expires_at,
        last_activity_at=now,
        ip_address=ip_address,
        user_agent=user_agent,
    )


def _vercel_get_session(self: AuthService, session_id: str):
    existing = _ORIG_GET_SESSION(self, session_id)
    if existing is not None:
        return existing

    verified = _verify_stateless_session_id(session_id)
    if not verified:
        return None
    user_id, exp_dt = verified
    user = self.get_user_by_id(user_id)
    if not user or not user.is_active:
        return None

    now = self._now()
    try:
        self.conn.execute(
            """
            INSERT OR IGNORE INTO sessions (session_id, user_id, created_at, expires_at, last_activity_at, ip_address, user_agent)
            VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            (session_id, user_id, now.isoformat(), exp_dt.isoformat(), now.isoformat(), None, None),
        )
        self.conn.commit()
    except Exception:
        pass

    return UserSession(
        session_id=session_id,
        user_id=user_id,
        created_at=now,
        expires_at=exp_dt,
        last_activity_at=now,
    )


AuthService.create_session = _vercel_create_session  # type: ignore[method-assign]
AuthService.get_session = _vercel_get_session  # type: ignore[method-assign]


def _ensure_demo_seeded(db_path: Path) -> None:
    """Initialize SQLite schema, default demo analyst user, and synthetic sample telemetry."""
    with _SEED_LOCK:
        repo = EventRepository(db_path)
        try:
            # Ensure demo analyst user ('user' / 'user1234') exists in isolated demo DB
            cur = repo.conn.cursor()
            cur.execute("SELECT user_id FROM users WHERE username = 'user' LIMIT 1;")
            if not cur.fetchone():
                now_str = datetime.now(timezone.utc).isoformat()
                cur.execute(
                    """
                    INSERT INTO users (user_id, username, email, password_hash, display_name, role, is_active, created_at, updated_at)
                    VALUES ('usr_default_user', 'user', 'user@local.traceproof', ?, 'Default User', 'analyst', 1, ?, ?);
                    """,
                    (hash_password("user1234"), now_str, now_str),
                )
                repo.conn.commit()

            # Ensure synthetic demo events/alerts exist when container /tmp starts fresh
            event_count_row = cur.execute("SELECT COUNT(*) FROM events;").fetchone()
            if event_count_row and event_count_row[0] == 0:
                demo_sources = [
                    ("auth-collector-01", "Authentication Collector", "auth", "json", "Synthetic authentication telemetry collector", "data/samples/auth_bruteforce_sample.json"),
                    ("auth-collector-01", "Authentication Collector", "auth", "json", "Synthetic authentication telemetry collector", "data/samples/password_spray_sample.json"),
                    ("auth-collector-01", "Authentication Collector", "auth", "json", "Synthetic authentication telemetry collector", "data/samples/distributed_auth_sample.json"),
                    ("endpoint-edr-01", "Endpoint EDR Sensor", "edr", "json", "Synthetic process execution telemetry collector", "data/samples/process_execution_sample.json"),
                ]
                for source_id, name, stype, fmt, desc, sample_rel in demo_sources:
                    if not repo.get_source(source_id):
                        repo.register_source(source_id, name, stype, fmt, desc)
                    sample_file = ROOT_DIR / sample_rel
                    if sample_file.exists():
                        repo.ingest_file_with_telemetry(file_path=sample_file, source_id=source_id)

                events = repo.get_events()
                if events:
                    alerts = DetectionEngine().evaluate(events)
                    for alert in alerts:
                        repo.save_alert(alert)

                existing_cases = repo.list_cases(classification="demo")
                all_alerts = repo.get_alerts(limit=3)
                if not existing_cases and all_alerts:
                    repo.create_case(
                        title="Synthetic Credential & Execution Triage Demo",
                        summary="Preloaded public demonstration case linking synthetic brute-force and suspicious PowerShell alerts.",
                        status="investigating",
                        severity="high",
                        assigned_analyst="user",
                        alert_ids=[a.alert_id for a in all_alerts[:2]],
                        classification="demo",
                    )
        finally:
            try:
                repo.conn.close()
            except Exception:
                pass


_ensure_demo_seeded(DB_PATH)
app = create_app(db_path=DB_PATH)


@app.middleware("http")
async def _ensure_tmp_db_ready(request: Request, call_next):
    if not DB_PATH.exists():
        _ensure_demo_seeded(DB_PATH)
    return await call_next(request)
