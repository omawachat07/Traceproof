"""SQLite storage interface for TraceProof."""

from pathlib import Path
import sqlite3
from typing import Optional, Union

SCHEMA_PATH = Path(__file__).parent / "schema.sql"


def migrate_schema(conn: sqlite3.Connection) -> None:
    """Ensure legacy databases seamlessly acquire Milestone 6 schema columns without data loss."""
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='alerts';")
    if not cursor.fetchone():
        return

    cursor.execute("PRAGMA table_info(alerts);")
    existing_cols = {row[1] for row in cursor.fetchall()}

    col_defs = [
        ("status", "TEXT NOT NULL DEFAULT 'new'"),
        ("assigned_to", "TEXT"),
        ("disposition_reason", "TEXT"),
        ("updated_at", "TEXT"),
        ("priority", "TEXT"),
        ("priority_reason", "TEXT"),
    ]
    for col_name, col_type in col_defs:
        if col_name not in existing_cols:
            cursor.execute(f"ALTER TABLE alerts ADD COLUMN {col_name} {col_type};")

    # Backfill missing values for legacy alerts
    cursor.execute(
        "UPDATE alerts SET updated_at = datetime('now', 'utc') WHERE updated_at IS NULL OR updated_at = '';"
    )
    cursor.execute(
        "UPDATE alerts SET priority = 'P3', priority_reason = 'Default priority assigned during migration' WHERE priority IS NULL;"
    )

    # Ensure cases table has classification column for public demo vs private operational isolation
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='cases';")
    if cursor.fetchone():
        cursor.execute("PRAGMA table_info(cases);")
        case_cols = {row[1] for row in cursor.fetchall()}
        if "classification" not in case_cols:
            cursor.execute("ALTER TABLE cases ADD COLUMN classification TEXT NOT NULL DEFAULT 'demo';")
        cursor.execute(
            "UPDATE cases SET classification = 'demo' WHERE classification IS NULL OR classification = '';"
        )

    # Ensure account, session, audit, and rate-limiting tables exist
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            user_id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            display_name TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'analyst',
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
        );
    """)
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);")

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
            expires_at TEXT NOT NULL,
            last_activity_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
            ip_address TEXT,
            user_agent TEXT,
            FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
        );
    """)
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);")

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_audit_log (
            audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
            event_type TEXT NOT NULL,
            user_id TEXT,
            actor TEXT NOT NULL,
            ip_address TEXT,
            details_json TEXT
        );
    """)
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_security_audit_timestamp ON security_audit_log(timestamp);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_security_audit_user ON security_audit_log(user_id);")

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_rate_limits (
            rate_key TEXT PRIMARY KEY,
            attempts INTEGER NOT NULL DEFAULT 0,
            first_attempt_at TEXT NOT NULL,
            locked_until TEXT
        );
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS collector_watermarks (
            channel TEXT PRIMARY KEY,
            last_record_id INTEGER NOT NULL DEFAULT 0,
            last_event_time TEXT,
            events_collected INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
        );
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS collector_status_log (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
            channel TEXT NOT NULL,
            status TEXT NOT NULL,
            message TEXT
        );
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS bootstrap_credentials (
            username TEXT PRIMARY KEY,
            initial_password TEXT,
            must_change INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
            cleared_at TEXT
        );
    """)

    # Migrate events.source_ip to nullable if currently NOT NULL
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='events';")
    if cursor.fetchone():
        cursor.execute("PRAGMA table_info(events);")
        events_info = cursor.fetchall()
        src_ip_col = next((c for c in events_info if c[1] == "source_ip"), None)
        if src_ip_col and src_ip_col[3] == 1:
            cursor.execute("PRAGMA foreign_keys = OFF;")
            cursor.execute("""
                CREATE TABLE events_new (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    user TEXT NOT NULL,
                    source_ip TEXT,
                    destination_ip TEXT,
                    source_port INTEGER,
                    destination_port INTEGER,
                    severity TEXT NOT NULL DEFAULT 'low',
                    details_json TEXT,
                    raw_event_json TEXT,
                    ingested_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
                );
            """)
            cursor.execute("INSERT INTO events_new SELECT * FROM events;")
            cursor.execute("DROP TABLE events;")
            cursor.execute("ALTER TABLE events_new RENAME TO events;")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_user ON events(user);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip);")
            cursor.execute("PRAGMA foreign_keys = ON;")

    # Migrate alerts.source_ip to nullable if currently NOT NULL
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='alerts';")
    if cursor.fetchone():
        cursor.execute("PRAGMA table_info(alerts);")
        alerts_info = cursor.fetchall()
        alert_src_ip = next((c for c in alerts_info if c[1] == "source_ip"), None)
        if alert_src_ip and alert_src_ip[3] == 1:
            cursor.execute("PRAGMA foreign_keys = OFF;")
            col_names = [c[1] for c in alerts_info]
            cols_str = ", ".join(col_names)
            cursor.execute(f"""
                CREATE TABLE alerts_new (
                    alert_id TEXT PRIMARY KEY,
                    rule_id TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    description TEXT,
                    explanation TEXT NOT NULL,
                    username TEXT NOT NULL,
                    source_ip TEXT,
                    triggered_at TEXT NOT NULL,
                    observed_time_window_json TEXT NOT NULL,
                    configured_thresholds_json TEXT NOT NULL,
                    observed_failures_count INTEGER NOT NULL,
                    recommended_action TEXT NOT NULL,
                    fingerprint TEXT UNIQUE NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
                    status TEXT NOT NULL DEFAULT 'new',
                    assigned_to TEXT,
                    disposition_reason TEXT,
                    updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
                    priority TEXT,
                    priority_reason TEXT
                );
            """)
            cursor.execute(f"INSERT INTO alerts_new ({cols_str}) SELECT {cols_str} FROM alerts;")
            cursor.execute("DROP TABLE alerts;")
            cursor.execute("ALTER TABLE alerts_new RENAME TO alerts;")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_triggered_at ON alerts(triggered_at);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_rule_id ON alerts(rule_id);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint ON alerts(fingerprint);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_assigned_to ON alerts(assigned_to);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_priority ON alerts(priority);")
            cursor.execute("PRAGMA foreign_keys = ON;")

    conn.commit()


def init_db(db_path: Optional[Union[str, Path]] = ":memory:") -> sqlite3.Connection:
    """Initialize SQLite database with the TraceProof schema and foreign keys enabled."""
    target_path = str(db_path) if db_path is not None else ":memory:"

    # If file-backed, ensure parent directory exists
    if target_path != ":memory:":
        parent = Path(target_path).resolve().parent
        parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(target_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")

    # First migrate existing tables if present before executing DDL/indexes
    migrate_schema(conn)

    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    conn.executescript(schema_sql)
    conn.commit()
    return conn
