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
