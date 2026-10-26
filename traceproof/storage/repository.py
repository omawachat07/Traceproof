"""Repository layer for persisting and retrieving events, alerts, cases, and notes."""

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional, Sequence, Union
import uuid

from traceproof.models.alert import Alert
from traceproof.models.case import (
    VALID_CASE_STATUSES,
    AlertNotFoundError,
    Case,
    CaseNotFoundError,
    EmptyNoteError,
    InvalidCaseStatusError,
)
from traceproof.models.event import SecurityEvent
from traceproof.models.note import CaseNote
from traceproof.storage.db import init_db


@dataclass(frozen=True)
class IngestionResult:
    """Summary of an event ingestion operation."""

    inserted: int
    duplicates: int
    total: int


class EventRepository:
    """Provides transactional storage and retrieval for Events, Alerts, Cases, and Notes."""

    def __init__(self, db_target: Union[str, Path, sqlite3.Connection] = ":memory:"):
        if isinstance(db_target, sqlite3.Connection):
            self.conn = db_target
            self._owns_connection = False
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA foreign_keys = ON;")
        else:
            self.conn = init_db(db_target)
            self._owns_connection = True

    # =========================================================================
    # EVENT OPERATIONS
    # =========================================================================

    def ingest_event(self, event: SecurityEvent) -> bool:
        """Ingest a single SecurityEvent idempotently."""
        result = self.ingest_events([event])
        return result.inserted == 1

    def ingest_events(self, events: Sequence[SecurityEvent]) -> IngestionResult:
        """Batch-ingest SecurityEvents inside a database transaction."""
        if not events:
            return IngestionResult(inserted=0, duplicates=0, total=0)

        sql = """
        INSERT INTO events (
            event_id, timestamp, event_type, action, status,
            user, source_ip, destination_ip, source_port,
            destination_port, severity, details_json, raw_event_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(event_id) DO NOTHING;
        """

        inserted_count = 0
        total_count = len(events)

        with self.conn:
            cursor = self.conn.cursor()
            for ev in events:
                utc_ts = ev.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                details_json = json.dumps(ev.details) if ev.details else "{}"
                raw_json = (
                    json.dumps(ev.raw_event)
                    if ev.raw_event is not None
                    else json.dumps(ev.to_dict())
                )

                cursor.execute(
                    sql,
                    (
                        ev.event_id,
                        utc_ts,
                        ev.event_type,
                        ev.action,
                        ev.status,
                        ev.user,
                        ev.source_ip,
                        ev.destination_ip,
                        ev.source_port,
                        ev.destination_port,
                        ev.severity,
                        details_json,
                        raw_json,
                    ),
                )
                if cursor.rowcount > 0:
                    inserted_count += 1

        duplicates_count = total_count - inserted_count
        return IngestionResult(
            inserted=inserted_count,
            duplicates=duplicates_count,
            total=total_count,
        )

    def get_events(
        self,
        user: Optional[str] = None,
        source_ip: Optional[str] = None,
        event_type: Optional[str] = None,
    ) -> List[SecurityEvent]:
        """Retrieve events in strict chronological order (ascending by timestamp)."""
        clauses = []
        params: List[Any] = []

        if user is not None:
            clauses.append("user = ?")
            params.append(user)
        if source_ip is not None:
            clauses.append("source_ip = ?")
            params.append(source_ip)
        if event_type is not None:
            clauses.append("event_type = ?")
            params.append(event_type)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"SELECT * FROM events {where_sql} ORDER BY timestamp ASC, event_id ASC;"

        cursor = self.conn.cursor()
        cursor.execute(query, params)
        rows = cursor.fetchall()
        return [self._row_to_event(row) for row in rows]

    def get_event_by_id(self, event_id: str) -> Optional[SecurityEvent]:
        """Retrieve a specific SecurityEvent by ID."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM events WHERE event_id = ?;", (event_id,))
        row = cursor.fetchone()
        if row is None:
            return None
        return self._row_to_event(row)

    # =========================================================================
    # ALERT OPERATIONS
    # =========================================================================

    def save_alert(self, alert: Alert) -> bool:
        """Persist an Alert and link its supporting events in a transaction."""
        insert_alert_sql = """
        INSERT INTO alerts (
            alert_id, rule_id, rule_name, title, severity,
            description, explanation, username, source_ip,
            triggered_at, observed_time_window_json, configured_thresholds_json,
            observed_failures_count, recommended_action, fingerprint
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(fingerprint) DO NOTHING;
        """

        link_event_sql = """
        INSERT INTO alert_events (alert_id, event_id)
        VALUES (?, ?)
        ON CONFLICT(alert_id, event_id) DO NOTHING;
        """

        utc_triggered = alert.triggered_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        window_json = json.dumps(alert.observed_time_window)
        thresholds_json = json.dumps(alert.configured_thresholds)

        with self.conn:
            cursor = self.conn.cursor()
            cursor.execute(
                insert_alert_sql,
                (
                    alert.alert_id,
                    alert.rule_id,
                    alert.rule_name,
                    alert.title,
                    alert.severity,
                    alert.description,
                    alert.explanation,
                    alert.username,
                    alert.source_ip,
                    utc_triggered,
                    window_json,
                    thresholds_json,
                    alert.observed_failures_count,
                    alert.recommended_action,
                    alert.fingerprint,
                ),
            )

            if cursor.rowcount == 0:
                return False

            # Link existing supporting events
            for event_id in alert.supporting_event_ids:
                cursor.execute("SELECT 1 FROM events WHERE event_id = ?;", (event_id,))
                if cursor.fetchone():
                    cursor.execute(link_event_sql, (alert.alert_id, event_id))

        return True

    def get_alerts(self) -> List[Alert]:
        """Retrieve all stored alerts ordered by triggered timestamp."""
        query = "SELECT * FROM alerts ORDER BY triggered_at ASC, alert_id ASC;"
        cursor = self.conn.cursor()
        cursor.execute(query)
        rows = cursor.fetchall()
        return [self._row_to_alert(row) for row in rows]

    def get_alert_by_id(self, alert_id: str) -> Optional[Alert]:
        """Retrieve a specific alert by ID."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM alerts WHERE alert_id = ?;", (alert_id,))
        row = cursor.fetchone()
        if row is None:
            return None
        return self._row_to_alert(row)

    def get_alert_supporting_events(self, alert_id: str) -> List[SecurityEvent]:
        """Fetch all supporting SecurityEvents linked to a specific alert."""
        query = """
        SELECT e.*
        FROM events e
        INNER JOIN alert_events ae ON e.event_id = ae.event_id
        WHERE ae.alert_id = ?
        ORDER BY e.timestamp ASC, e.event_id ASC;
        """
        cursor = self.conn.cursor()
        cursor.execute(query, (alert_id,))
        rows = cursor.fetchall()
        return [self._row_to_event(row) for row in rows]

    # =========================================================================
    # CASE MANAGEMENT OPERATIONS (Milestone 3)
    # =========================================================================

    def create_case(
        self,
        title: str,
        summary: str = "",
        status: str = "open",
        severity: str = "medium",
        assigned_analyst: str = "analyst",
        alert_ids: Optional[Sequence[str]] = None,
        case_id: Optional[str] = None,
    ) -> Case:
        """Create a new incident investigation case."""
        if not title or not title.strip():
            raise ValueError("Case title cannot be empty.")

        clean_status = status.strip().lower()
        if clean_status not in VALID_CASE_STATUSES:
            raise InvalidCaseStatusError(clean_status)

        target_case_id = (
            case_id.strip() if case_id and case_id.strip() else f"case-{uuid.uuid4().hex[:12]}"
        )
        target_summary = summary.strip() if summary else ""
        clean_severity = severity.strip().lower() if severity else "medium"
        clean_analyst = assigned_analyst.strip() if assigned_analyst else "analyst"

        target_alert_ids = list(alert_ids) if alert_ids else []
        for aid in target_alert_ids:
            if not self.get_alert_by_id(aid):
                raise AlertNotFoundError(aid)

        now = datetime.now(timezone.utc).replace(microsecond=0)
        now_str = now.strftime("%Y-%m-%dT%H:%M:%SZ")

        insert_case_sql = """
        INSERT INTO cases (
            case_id, title, summary, description, severity, status,
            assigned_analyst, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
        """

        link_alert_sql = """
        INSERT INTO case_alerts (case_id, alert_id, linked_at)
        VALUES (?, ?, ?)
        ON CONFLICT(case_id, alert_id) DO NOTHING;
        """

        with self.conn:
            cursor = self.conn.cursor()
            cursor.execute(
                insert_case_sql,
                (
                    target_case_id,
                    title.strip(),
                    target_summary,
                    target_summary,
                    clean_severity,
                    clean_status,
                    clean_analyst,
                    now_str,
                    now_str,
                ),
            )
            for aid in target_alert_ids:
                cursor.execute(link_alert_sql, (target_case_id, aid, now_str))

        return Case(
            case_id=target_case_id,
            title=title.strip(),
            summary=target_summary,
            status=clean_status,
            severity=clean_severity,
            assigned_analyst=clean_analyst,
            created_at=now,
            updated_at=now,
            alert_ids=tuple(target_alert_ids),
        )

    def get_case(self, case_id: str) -> Optional[Case]:
        """Retrieve a case by ID with its attached alert IDs."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM cases WHERE case_id = ?;", (case_id,))
        row = cursor.fetchone()
        if row is None:
            return None

        cursor.execute(
            "SELECT alert_id FROM case_alerts WHERE case_id = ? ORDER BY linked_at ASC, alert_id ASC;",
            (case_id,),
        )
        alert_ids = tuple(r["alert_id"] for r in cursor.fetchall())
        return self._row_to_case(row, alert_ids)

    def list_cases(self, status: Optional[str] = None) -> List[Case]:
        """List cases ordered by creation timestamp descending."""
        clauses = []
        params: List[Any] = []
        if status is not None:
            clean_status = status.strip().lower()
            if clean_status not in VALID_CASE_STATUSES:
                raise InvalidCaseStatusError(clean_status)
            clauses.append("status = ?")
            params.append(clean_status)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"SELECT * FROM cases {where_sql} ORDER BY created_at DESC, case_id ASC;"

        cursor = self.conn.cursor()
        cursor.execute(query, params)
        rows = cursor.fetchall()

        cases: List[Case] = []
        for row in rows:
            cursor.execute(
                "SELECT alert_id FROM case_alerts WHERE case_id = ? ORDER BY linked_at ASC, alert_id ASC;",
                (row["case_id"],),
            )
            aids = tuple(r["alert_id"] for r in cursor.fetchall())
            cases.append(self._row_to_case(row, aids))
        return cases

    def update_case(
        self,
        case_id: str,
        status: Optional[str] = None,
        summary: Optional[str] = None,
        title: Optional[str] = None,
        assigned_analyst: Optional[str] = None,
    ) -> Case:
        """Update case status, summary, title, or assignee."""
        existing = self.get_case(case_id)
        if not existing:
            raise CaseNotFoundError(case_id)

        updates = []
        params: List[Any] = []

        if status is not None:
            clean_status = status.strip().lower()
            if clean_status not in VALID_CASE_STATUSES:
                raise InvalidCaseStatusError(clean_status)
            updates.append("status = ?")
            params.append(clean_status)

        if summary is not None:
            clean_summary = summary.strip()
            updates.append("summary = ?")
            updates.append("description = ?")
            params.append(clean_summary)
            params.append(clean_summary)

        if title is not None:
            if not title.strip():
                raise ValueError("Case title cannot be empty.")
            updates.append("title = ?")
            params.append(title.strip())

        if assigned_analyst is not None:
            updates.append("assigned_analyst = ?")
            params.append(assigned_analyst.strip() or "analyst")

        if not updates:
            return existing

        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        updates.append("updated_at = ?")
        params.append(now_str)
        params.append(case_id)

        sql = f"UPDATE cases SET {', '.join(updates)} WHERE case_id = ?;"
        with self.conn:
            self.conn.execute(sql, params)

        updated = self.get_case(case_id)
        assert updated is not None
        return updated

    def attach_alert_to_case(self, case_id: str, alert_id: str) -> bool:
        """Attach an existing alert to an existing case idempotently."""
        case = self.get_case(case_id)
        if not case:
            raise CaseNotFoundError(case_id)

        alert = self.get_alert_by_id(alert_id)
        if not alert:
            raise AlertNotFoundError(alert_id)

        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        sql = """
        INSERT INTO case_alerts (case_id, alert_id, linked_at)
        VALUES (?, ?, ?)
        ON CONFLICT(case_id, alert_id) DO NOTHING;
        """

        with self.conn:
            cursor = self.conn.cursor()
            cursor.execute(sql, (case_id, alert_id, now_str))
            if cursor.rowcount > 0:
                self.conn.execute(
                    "UPDATE cases SET updated_at = ? WHERE case_id = ?;",
                    (now_str, case_id),
                )
                return True
        return False

    def get_case_alerts(self, case_id: str) -> List[Alert]:
        """Fetch all alerts attached to a case in chronological order."""
        case = self.get_case(case_id)
        if not case:
            raise CaseNotFoundError(case_id)

        query = """
        SELECT a.*
        FROM alerts a
        INNER JOIN case_alerts ca ON a.alert_id = ca.alert_id
        WHERE ca.case_id = ?
        ORDER BY a.triggered_at ASC, a.alert_id ASC;
        """
        cursor = self.conn.cursor()
        cursor.execute(query, (case_id,))
        rows = cursor.fetchall()
        return [self._row_to_alert(row) for row in rows]

    # =========================================================================
    # INVESTIGATION NOTES OPERATIONS (Milestone 3)
    # =========================================================================

    def add_case_note(
        self,
        case_id: str,
        content: str,
        analyst: str = "analyst",
        note_id: Optional[str] = None,
    ) -> CaseNote:
        """Append a timestamped analyst investigation note to a case."""
        case = self.get_case(case_id)
        if not case:
            raise CaseNotFoundError(case_id)

        if not content or not content.strip():
            raise EmptyNoteError()

        target_note_id = (
            note_id.strip() if note_id and note_id.strip() else f"note-{uuid.uuid4().hex[:12]}"
        )
        clean_analyst = analyst.strip() if analyst and analyst.strip() else "analyst"
        clean_content = content.strip()

        now = datetime.now(timezone.utc).replace(microsecond=0)
        now_str = now.strftime("%Y-%m-%dT%H:%M:%SZ")

        insert_sql = """
        INSERT INTO case_notes (note_id, case_id, analyst, content, created_at)
        VALUES (?, ?, ?, ?, ?);
        """

        with self.conn:
            self.conn.execute(
                insert_sql,
                (target_note_id, case_id, clean_analyst, clean_content, now_str),
            )
            self.conn.execute(
                "UPDATE cases SET updated_at = ? WHERE case_id = ?;",
                (now_str, case_id),
            )

        return CaseNote(
            note_id=target_note_id,
            case_id=case_id,
            analyst=clean_analyst,
            content=clean_content,
            created_at=now,
        )

    def get_case_notes(self, case_id: str) -> List[CaseNote]:
        """Retrieve all analyst notes for a case ordered chronologically."""
        case = self.get_case(case_id)
        if not case:
            raise CaseNotFoundError(case_id)

        query = "SELECT * FROM case_notes WHERE case_id = ? ORDER BY created_at ASC, rowid ASC;"
        cursor = self.conn.cursor()
        cursor.execute(query, (case_id,))
        rows = cursor.fetchall()
        return [self._row_to_note(row) for row in rows]

    def close(self) -> None:
        """Close connection if owned by this repository instance."""
        if self._owns_connection and self.conn:
            self.conn.close()

    # =========================================================================
    # ROW PARSERS
    # =========================================================================

    def _row_to_event(self, row: sqlite3.Row) -> SecurityEvent:
        """Convert a database row into a SecurityEvent instance."""
        ts = datetime.fromisoformat(row["timestamp"])
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        else:
            ts = ts.astimezone(timezone.utc)

        details = json.loads(row["details_json"]) if row["details_json"] else {}
        raw = json.loads(row["raw_event_json"]) if row["raw_event_json"] else None

        return SecurityEvent(
            event_id=row["event_id"],
            timestamp=ts,
            event_type=row["event_type"],
            action=row["action"],
            status=row["status"],
            user=row["user"],
            source_ip=row["source_ip"],
            destination_ip=row["destination_ip"],
            source_port=row["source_port"],
            destination_port=row["destination_port"],
            severity=row["severity"],
            details=details,
            raw_event=raw,
        )

    def _row_to_alert(self, row: sqlite3.Row) -> Alert:
        """Convert an alerts table row into an Alert instance."""
        triggered = datetime.fromisoformat(row["triggered_at"])
        if triggered.tzinfo is None:
            triggered = triggered.replace(tzinfo=timezone.utc)
        else:
            triggered = triggered.astimezone(timezone.utc)

        created = None
        if "created_at" in row.keys() and row["created_at"]:
            try:
                created = datetime.fromisoformat(row["created_at"]).replace(tzinfo=timezone.utc)
            except Exception:
                created = None

        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT event_id FROM alert_events WHERE alert_id = ? ORDER BY event_id ASC;",
            (row["alert_id"],),
        )
        supporting_ids = tuple(r["event_id"] for r in cursor.fetchall())

        return Alert(
            alert_id=row["alert_id"],
            rule_id=row["rule_id"],
            rule_name=row["rule_name"],
            title=row["title"],
            severity=row["severity"],
            description=row["description"] or "",
            explanation=row["explanation"],
            username=row["username"],
            source_ip=row["source_ip"],
            triggered_at=triggered,
            observed_time_window=json.loads(row["observed_time_window_json"]),
            configured_thresholds=json.loads(row["configured_thresholds_json"]),
            observed_failures_count=int(row["observed_failures_count"]),
            supporting_event_ids=supporting_ids,
            recommended_action=row["recommended_action"],
            fingerprint=row["fingerprint"],
            created_at=created,
        )

    def _row_to_case(self, row: sqlite3.Row, alert_ids: Tuple[str, ...]) -> Case:
        """Convert a cases table row into a Case instance."""
        created = datetime.fromisoformat(row["created_at"])
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        else:
            created = created.astimezone(timezone.utc)

        updated = datetime.fromisoformat(row["updated_at"])
        if updated.tzinfo is None:
            updated = updated.replace(tzinfo=timezone.utc)
        else:
            updated = updated.astimezone(timezone.utc)

        summary_val = row["summary"] if "summary" in row.keys() and row["summary"] else (row["description"] or "")

        return Case(
            case_id=row["case_id"],
            title=row["title"],
            summary=summary_val,
            status=row["status"],
            severity=row["severity"],
            assigned_analyst=row["assigned_analyst"] or "analyst",
            created_at=created,
            updated_at=updated,
            alert_ids=alert_ids,
        )

    def _row_to_note(self, row: sqlite3.Row) -> CaseNote:
        """Convert a case_notes row into a CaseNote instance."""
        created = datetime.fromisoformat(row["created_at"])
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        else:
            created = created.astimezone(timezone.utc)

        return CaseNote(
            note_id=row["note_id"],
            case_id=row["case_id"],
            analyst=row["analyst"],
            content=row["content"],
            created_at=created,
        )
