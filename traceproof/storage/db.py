"""SQLite storage interface for TraceProof."""

from pathlib import Path
import sqlite3
from typing import Optional, Union

SCHEMA_PATH = Path(__file__).parent / "schema.sql"


def init_db(db_path: Optional[Union[str, Path]] = ":memory:") -> sqlite3.Connection:
    """Initialize SQLite database with the TraceProof schema and foreign keys enabled."""
    target_path = str(db_path) if db_path is not None else ":memory:"

    # If file-backed, ensure parent directory exists
    if target_path != ":memory:":
        parent = Path(target_path).resolve().parent
        parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(target_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")

    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    conn.executescript(schema_sql)
    conn.commit()
    return conn
