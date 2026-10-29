"""Repository layer for persisting and retrieving events, alerts, cases, and notes."""

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union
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
from traceproof.models.soc import (
    ALLOWED_ALERT_TRANSITIONS,
    VALID_ALERT_STATUSES,
    AlertHistoryEntry,
    IngestionRunRecord,
    IngestionSource,
    InvalidAlertStatusTransitionError,
    PlaybookExecutionResult,
)
from traceproof.parser.event_parser import parse_event
from traceproof.parser.exceptions import EventParsingError
from traceproof.soc.prioritization import calculate_alert_priority
from traceproof.storage.db import init_db, migrate_schema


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
            migrate_schema(self.conn)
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
    # COLLECTOR WATERMARK OPERATIONS
    # =========================================================================

    def get_collector_watermark(self, channel: str) -> Optional[int]:
        """Retrieve the last processed record ID for a specific channel."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT last_record_id FROM collector_watermarks WHERE channel = ?;", (channel,))
        row = cursor.fetchone()
        return row["last_record_id"] if row else None

    def update_collector_watermark(
        self,
        channel: str,
        last_record_id: int,
        last_event_time: Optional[str] = None,
        events_collected_delta: int = 0,
    ) -> None:
        """Update watermark and collection progress for a channel."""
        with self.conn:
            cursor = self.conn.cursor()
            cursor.execute(
                """
                INSERT INTO collector_watermarks (channel, last_record_id, last_event_time, events_collected, updated_at)
                VALUES (?, ?, ?, ?, datetime('now', 'utc'))
                ON CONFLICT(channel) DO UPDATE SET
                    last_record_id = MAX(collector_watermarks.last_record_id, excluded.last_record_id),
                    last_event_time = COALESCE(excluded.last_event_time, collector_watermarks.last_event_time),
                    events_collected = collector_watermarks.events_collected + excluded.events_collected,
                    updated_at = datetime('now', 'utc');
                """,
                (channel, last_record_id, last_event_time, events_collected_delta),
            )

    def get_all_collector_watermarks(self) -> Dict[str, Dict[str, Any]]:
        """Retrieve all channel watermarks and collected metrics."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM collector_watermarks;")
        rows = cursor.fetchall()
        return {
            row["channel"]: {
                "last_record_id": row["last_record_id"],
                "last_event_time": row["last_event_time"],
                "events_collected": row["events_collected"],
                "updated_at": row["updated_at"],
            }
            for row in rows
        }

    def log_security_audit(
        self,
        event_type: str,
        actor: str,
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Append an entry to the append-only security audit log."""
        cursor = self.conn.cursor()
        now_str = datetime.now(timezone.utc).isoformat()
        details_json = json.dumps(details or {})
        with self.conn:
            cursor.execute(
                """
                INSERT INTO security_audit_log (timestamp, event_type, user_id, actor, ip_address, details_json)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (now_str, event_type, user_id, actor, ip_address, details_json),
            )

    # =========================================================================
    # ALERT OPERATIONS
    # =========================================================================

    def save_alert(self, alert: Alert) -> bool:
        """Persist an Alert and link its supporting events in a transaction."""
        # Calculate priority if not set
        priority = alert.priority
        priority_reason = alert.priority_reason
        if not priority:
            priority, priority_reason = calculate_alert_priority(alert)

        status = alert.status or "new"
        assigned_to = alert.assigned_to
        disposition_reason = alert.disposition_reason
        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        updated_at = (
            alert.updated_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if alert.updated_at
            else now_utc
        )

        insert_alert_sql = """
        INSERT INTO alerts (
            alert_id, rule_id, rule_name, title, severity,
            description, explanation, username, source_ip,
            triggered_at, observed_time_window_json, configured_thresholds_json,
            observed_failures_count, recommended_action, fingerprint,
            status, assigned_to, disposition_reason, updated_at, priority, priority_reason
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    status,
                    assigned_to,
                    disposition_reason,
                    updated_at,
                    priority,
                    priority_reason,
                ),
            )

            if cursor.rowcount == 0:
                return False

            # Link existing supporting events
            for event_id in alert.supporting_event_ids:
                cursor.execute("SELECT 1 FROM events WHERE event_id = ?;", (event_id,))
                if cursor.fetchone():
                    cursor.execute(link_event_sql, (alert.alert_id, event_id))

            # Record initial history audit
            cursor.execute(
                """
                INSERT INTO alert_history (
                    alert_id, timestamp, actor, action, field_name, previous_value, new_value, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    alert.alert_id,
                    now_utc,
                    "system",
                    "alert_created",
                    "status",
                    None,
                    status,
                    f"Alert detected by rule {alert.rule_id}",
                ),
            )

        return True

    def get_alerts(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        rule_id: Optional[str] = None,
        username: Optional[str] = None,
        source_ip: Optional[str] = None,
        priority: Optional[str] = None,
        assigned_to: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: Optional[int] = None,
        sort_by: str = "triggered_at",
        sort_order: str = "ASC",
    ) -> List[Alert]:
        """Retrieve stored alerts with optional multi-attribute filtering and sorting."""
        clauses = []
        params = []

        if status:
            clauses.append("LOWER(status) = ?")
            params.append(status.strip().lower())

        if severity:
            clauses.append("LOWER(severity) = ?")
            params.append(severity.strip().lower())

        if rule_id:
            clauses.append("UPPER(rule_id) = ?")
            params.append(rule_id.strip().upper())

        if username:
            clauses.append("LOWER(username) = ?")
            params.append(username.strip().lower())

        if source_ip:
            clauses.append("source_ip = ?")
            params.append(source_ip.strip())

        if priority:
            clauses.append("UPPER(priority) = ?")
            params.append(priority.strip().upper())

        if assigned_to is not None:
            clean_assign = assigned_to.strip()
            if clean_assign.lower() in ("unassigned", "none", ""):
                clauses.append("(assigned_to IS NULL OR assigned_to = '')")
            else:
                clauses.append("assigned_to = ?")
                params.append(clean_assign)

        if start_time:
            utc_start = (
                start_time
                if start_time.tzinfo is not None
                else start_time.replace(tzinfo=timezone.utc)
            ).astimezone(timezone.utc)
            clauses.append("triggered_at >= ?")
            params.append(utc_start.strftime("%Y-%m-%dT%H:%M:%SZ"))

        if end_time:
            utc_end = (
                end_time
                if end_time.tzinfo is not None
                else end_time.replace(tzinfo=timezone.utc)
            ).astimezone(timezone.utc)
            clauses.append("triggered_at <= ?")
            params.append(utc_end.strftime("%Y-%m-%dT%H:%M:%SZ"))

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        # Validate sorting column
        allowed_sorts = {
            "triggered_at": "triggered_at",
            "created_at": "created_at",
            "updated_at": "updated_at",
            "priority": "priority",
            "severity": "severity",
            "alert_id": "alert_id",
            "status": "status",
        }
        order_col = allowed_sorts.get(sort_by.lower(), "triggered_at")
        order_dir = "DESC" if sort_order.strip().upper() == "DESC" else "ASC"

        limit_sql = f"LIMIT {int(limit)}" if limit is not None and limit > 0 else ""

        query = f"SELECT * FROM alerts {where_sql} ORDER BY {order_col} {order_dir}, alert_id ASC {limit_sql};"
        cursor = self.conn.cursor()
        cursor.execute(query, params)
        rows = cursor.fetchall()
        return [self._row_to_alert(row) for row in rows]

    def update_alert_status(
        self,
        alert_id: str,
        new_status: str,
        actor: str = "analyst",
        reason: Optional[str] = None,
    ) -> Alert:
        """Update an alert's status following the SOC lifecycle state machine."""
        alert = self.get_alert_by_id(alert_id)
        if alert is None:
            raise AlertNotFoundError(alert_id)

        clean_new = new_status.strip().lower()
        if clean_new not in VALID_ALERT_STATUSES:
            raise ValueError(
                f"Invalid alert status '{new_status}'. Allowed statuses: {sorted(VALID_ALERT_STATUSES)}"
            )

        curr_status = alert.status.lower()
        if curr_status != clean_new:
            allowed = ALLOWED_ALERT_TRANSITIONS.get(curr_status, ())
            if clean_new not in allowed:
                raise InvalidAlertStatusTransitionError(curr_status, clean_new)

        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        clean_actor = actor.strip() if actor and actor.strip() else "analyst"
        clean_reason = reason.strip() if reason and reason.strip() else None

        with self.conn:
            cursor = self.conn.cursor()
            cursor.execute(
                """
                UPDATE alerts
                SET status = ?, disposition_reason = COALESCE(?, disposition_reason), updated_at = ?
                WHERE alert_id = ?;
                """,
                (clean_new, clean_reason, now_utc, alert_id),
            )
            cursor.execute(
                """
                INSERT INTO alert_history (
                    alert_id, timestamp, actor, action, field_name, previous_value, new_value, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    alert_id,
                    now_utc,
                    clean_actor,
                    "status_change",
                    "status",
                    curr_status,
                    clean_new,
                    clean_reason or f"Status transitioned to {clean_new}",
                ),
            )

        updated_alert = self.get_alert_by_id(alert_id)
        assert updated_alert is not None
        return updated_alert

    def assign_alert(
        self,
        alert_id: str,
        assigned_to: str,
        actor: str = "analyst",
        reason: Optional[str] = None,
    ) -> Alert:
        """Assign an alert to an analyst and transition 'new' alerts to 'triaged'."""
        alert = self.get_alert_by_id(alert_id)
        if alert is None:
            raise AlertNotFoundError(alert_id)

        clean_assigned = assigned_to.strip()
        prev_assigned = alert.assigned_to
        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        clean_actor = actor.strip() if actor and actor.strip() else "analyst"

        with self.conn:
            cursor = self.conn.cursor()
            new_status = "triaged" if alert.status == "new" else alert.status
            cursor.execute(
                """
                UPDATE alerts
                SET assigned_to = ?, status = ?, updated_at = ?
                WHERE alert_id = ?;
                """,
                (clean_assigned, new_status, now_utc, alert_id),
            )
            cursor.execute(
                """
                INSERT INTO alert_history (
                    alert_id, timestamp, actor, action, field_name, previous_value, new_value, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    alert_id,
                    now_utc,
                    clean_actor,
                    "assignment",
                    "assigned_to",
                    prev_assigned,
                    clean_assigned,
                    reason or f"Assigned to {clean_assigned}",
                ),
            )
            if new_status != alert.status:
                cursor.execute(
                    """
                    INSERT INTO alert_history (
                        alert_id, timestamp, actor, action, field_name, previous_value, new_value, reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        alert_id,
                        now_utc,
                        clean_actor,
                        "status_change",
                        "status",
                        alert.status,
                        new_status,
                        "Auto-triaged upon analyst assignment",
                    ),
                )

        updated_alert = self.get_alert_by_id(alert_id)
        assert updated_alert is not None
        return updated_alert

    def get_alert_history(self, alert_id: str) -> List[AlertHistoryEntry]:
        """Fetch chronological audit history records for an alert."""
        cursor = self.conn.cursor()
        cursor.execute(
            """
            SELECT * FROM alert_history
            WHERE alert_id = ?
            ORDER BY history_id ASC, timestamp ASC;
            """,
            (alert_id,),
        )
        rows = cursor.fetchall()
        entries: List[AlertHistoryEntry] = []
        for r in rows:
            ts = datetime.fromisoformat(r["timestamp"]).replace(tzinfo=timezone.utc)
            entries.append(
                AlertHistoryEntry(
                    history_id=r["history_id"],
                    alert_id=r["alert_id"],
                    timestamp=ts,
                    actor=r["actor"],
                    action=r["action"],
                    field_name=r["field_name"],
                    previous_value=r["previous_value"],
                    new_value=r["new_value"],
                    reason=r["reason"],
                )
            )
        return entries

    def get_alert_summary(self) -> Dict[str, Any]:
        """Aggregate summary counts of stored alerts across status, severity, and priority."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT status, count(*) as cnt FROM alerts GROUP BY status;")
        status_counts = {r["status"]: r["cnt"] for r in cursor.fetchall()}

        cursor.execute("SELECT severity, count(*) as cnt FROM alerts GROUP BY severity;")
        severity_counts = {r["severity"].lower(): r["cnt"] for r in cursor.fetchall()}

        cursor.execute("SELECT priority, count(*) as cnt FROM alerts WHERE priority IS NOT NULL GROUP BY priority;")
        priority_counts = {r["priority"]: r["cnt"] for r in cursor.fetchall()}

        cursor.execute("SELECT rule_id, count(*) as cnt FROM alerts GROUP BY rule_id;")
        rule_counts = {r["rule_id"]: r["cnt"] for r in cursor.fetchall()}

        cursor.execute("SELECT count(*) as total FROM alerts;")
        total_alerts = cursor.fetchone()["total"]

        cursor.execute("SELECT count(*) as unassigned FROM alerts WHERE assigned_to IS NULL OR assigned_to = '';")
        unassigned_count = cursor.fetchone()["unassigned"]

        return {
            "total_alerts": total_alerts,
            "unassigned_alerts": unassigned_count,
            "by_status": {s: status_counts.get(s, 0) for s in sorted(VALID_ALERT_STATUSES)},
            "by_severity": severity_counts,
            "by_priority": {p: priority_counts.get(p, 0) for p in ("P1", "P2", "P3", "P4")},
            "by_rule": rule_counts,
        }

    # =========================================================================
    # SOURCE REGISTRY & INGESTION TELEMETRY (Milestone 6)
    # =========================================================================

    def register_source(
        self,
        source_id: str,
        name: str,
        source_type: str,
        format: str,
        description: str = "",
    ) -> IngestionSource:
        """Register or update a telemetry source."""
        clean_id = source_id.strip()
        clean_name = name.strip()
        clean_type = source_type.strip().lower()
        clean_fmt = format.strip().lower()
        clean_desc = description.strip() if description else ""
        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        with self.conn:
            cursor = self.conn.cursor()
            cursor.execute(
                """
                INSERT INTO ingestion_sources (
                    source_id, name, source_type, format, description, registered_at, most_recent_status
                ) VALUES (?, ?, ?, ?, ?, ?, 'never_run')
                ON CONFLICT(source_id) DO UPDATE SET
                    name = excluded.name,
                    source_type = excluded.source_type,
                    format = excluded.format,
                    description = excluded.description;
                """,
                (clean_id, clean_name, clean_type, clean_fmt, clean_desc, now_utc),
            )

        source = self.get_source(clean_id)
        assert source is not None
        return source

    def get_source(self, source_id: str) -> Optional[IngestionSource]:
        """Fetch registered ingestion source by ID."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM ingestion_sources WHERE source_id = ?;", (source_id.strip(),))
        row = cursor.fetchone()
        if row is None:
            return None
        reg_at = datetime.fromisoformat(row["registered_at"]).replace(tzinfo=timezone.utc)
        last_ing = (
            datetime.fromisoformat(row["last_ingested_at"]).replace(tzinfo=timezone.utc)
            if row["last_ingested_at"]
            else None
        )
        return IngestionSource(
            source_id=row["source_id"],
            name=row["name"],
            source_type=row["source_type"],
            format=row["format"],
            description=row["description"] or "",
            registered_at=reg_at,
            last_ingested_at=last_ing,
            most_recent_status=row["most_recent_status"],
        )

    def list_sources(self) -> List[IngestionSource]:
        """List all registered ingestion sources."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM ingestion_sources ORDER BY registered_at ASC;")
        rows = cursor.fetchall()
        sources: List[IngestionSource] = []
        for row in rows:
            reg_at = datetime.fromisoformat(row["registered_at"]).replace(tzinfo=timezone.utc)
            last_ing = (
                datetime.fromisoformat(row["last_ingested_at"]).replace(tzinfo=timezone.utc)
                if row["last_ingested_at"]
                else None
            )
            sources.append(
                IngestionSource(
                    source_id=row["source_id"],
                    name=row["name"],
                    source_type=row["source_type"],
                    format=row["format"],
                    description=row["description"] or "",
                    registered_at=reg_at,
                    last_ingested_at=last_ing,
                    most_recent_status=row["most_recent_status"],
                )
            )
        return sources

    def record_ingestion_run(
        self,
        source_path: str,
        status: str,
        accepted_count: int,
        duplicate_count: int,
        malformed_count: int,
        source_id: Optional[str] = None,
        run_id: Optional[str] = None,
        error_summary: Optional[str] = None,
        started_at: Optional[datetime] = None,
        completed_at: Optional[datetime] = None,
    ) -> IngestionRunRecord:
        """Persist an ingestion run execution record with counts and status."""
        clean_run_id = run_id or f"run-{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc)
        start_ts = started_at or now
        comp_ts = completed_at or now

        start_str = start_ts.strftime("%Y-%m-%dT%H:%M:%SZ")
        comp_str = comp_ts.strftime("%Y-%m-%dT%H:%M:%SZ")

        with self.conn:
            cursor = self.conn.cursor()
            cursor.execute(
                """
                INSERT INTO ingestion_runs (
                    run_id, source_id, source_path, started_at, completed_at,
                    status, accepted_count, duplicate_count, malformed_count, error_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    clean_run_id,
                    source_id,
                    str(source_path),
                    start_str,
                    comp_str,
                    status,
                    accepted_count,
                    duplicate_count,
                    malformed_count,
                    error_summary,
                ),
            )
            if source_id:
                cursor.execute(
                    """
                    UPDATE ingestion_sources
                    SET last_ingested_at = ?, most_recent_status = ?
                    WHERE source_id = ?;
                    """,
                    (comp_str, status, source_id),
                )

        return IngestionRunRecord(
            run_id=clean_run_id,
            source_id=source_id,
            source_path=str(source_path),
            started_at=start_ts,
            completed_at=comp_ts,
            status=status,
            accepted_count=accepted_count,
            duplicate_count=duplicate_count,
            malformed_count=malformed_count,
            error_summary=error_summary,
        )

    def list_ingestion_runs(
        self,
        source_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[IngestionRunRecord]:
        """Fetch recent ingestion runs ordered newest first."""
        cursor = self.conn.cursor()
        if source_id:
            cursor.execute(
                "SELECT * FROM ingestion_runs WHERE source_id = ? ORDER BY started_at DESC LIMIT ?;",
                (source_id, limit),
            )
        else:
            cursor.execute("SELECT * FROM ingestion_runs ORDER BY started_at DESC LIMIT ?;", (limit,))
        rows = cursor.fetchall()
        runs: List[IngestionRunRecord] = []
        for row in rows:
            start_ts = datetime.fromisoformat(row["started_at"]).replace(tzinfo=timezone.utc)
            comp_ts = (
                datetime.fromisoformat(row["completed_at"]).replace(tzinfo=timezone.utc)
                if row["completed_at"]
                else None
            )
            runs.append(
                IngestionRunRecord(
                    run_id=row["run_id"],
                    source_id=row["source_id"],
                    source_path=row["source_path"],
                    started_at=start_ts,
                    completed_at=comp_ts,
                    status=row["status"],
                    accepted_count=row["accepted_count"],
                    duplicate_count=row["duplicate_count"],
                    malformed_count=row["malformed_count"],
                    error_summary=row["error_summary"],
                )
            )
        return runs

    def ingest_file_with_telemetry(
        self,
        file_path: Union[str, Path],
        source_id: Optional[str] = None,
        display_name: Optional[str] = None,
    ) -> IngestionRunRecord:
        """Parse and ingest a file while capturing health telemetry (accepted, duplicate, malformed counts)."""
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Source file not found: {path}")

        persisted_source_name = Path(display_name).name if display_name else path.name

        started_at = datetime.now(timezone.utc)
        try:
            raw_text = path.read_text(encoding="utf-8").strip()
        except UnicodeDecodeError as err:
            completed_at = datetime.now(timezone.utc)
            return self.record_ingestion_run(
                source_path=persisted_source_name,
                status="failed",
                accepted_count=0,
                duplicate_count=0,
                malformed_count=1,
                source_id=source_id,
                error_summary=f"Encoding error: File must be UTF-8 encoded text ({err})",
                started_at=started_at,
                completed_at=completed_at,
            )

        valid_events: List[SecurityEvent] = []
        malformed_count = 0
        error_messages: List[str] = []

        if raw_text.startswith("["):
            try:
                items = json.loads(raw_text)
                for idx, item in enumerate(items):
                    try:
                        valid_events.append(parse_event(item))
                    except EventParsingError as err:
                        malformed_count += 1
                        if len(error_messages) < 5:
                            error_messages.append(f"Item #{idx}: {err}")
            except Exception as err:
                completed_at = datetime.now(timezone.utc)
                return self.record_ingestion_run(
                    source_path=persisted_source_name,
                    status="failed",
                    accepted_count=0,
                    duplicate_count=0,
                    malformed_count=1,
                    source_id=source_id,
                    error_summary=f"JSON decode failure: {err}",
                    started_at=started_at,
                    completed_at=completed_at,
                )
        else:
            for line_no, line in enumerate(raw_text.splitlines(), start=1):
                clean_l = line.strip()
                if not clean_l:
                    continue
                try:
                    valid_events.append(parse_event(clean_l))
                except EventParsingError as err:
                    malformed_count += 1
                    if len(error_messages) < 5:
                        error_messages.append(f"Line #{line_no}: {err}")

        ingest_res = self.ingest_events(valid_events)
        completed_at = datetime.now(timezone.utc)

        if malformed_count > 0 and ingest_res.inserted == 0 and ingest_res.duplicates == 0:
            status = "failed"
        elif malformed_count > 0:
            status = "partial"
        else:
            status = "success"

        summary = "; ".join(error_messages) if error_messages else None

        return self.record_ingestion_run(
            source_path=persisted_source_name,
            status=status,
            accepted_count=ingest_res.inserted,
            duplicate_count=ingest_res.duplicates,
            malformed_count=malformed_count,
            source_id=source_id,
            error_summary=summary,
            started_at=started_at,
            completed_at=completed_at,
        )

    # =========================================================================
    # SAFE RESPONSE PLAYBOOK SIMULATION OPERATIONS (Milestone 6)
    # =========================================================================

    def record_playbook_run(self, result: PlaybookExecutionResult) -> None:
        """Persist a simulated playbook execution and add an alert audit history entry."""
        with self.conn:
            cursor = self.conn.cursor()
            cursor.execute(
                """
                INSERT INTO playbook_runs (
                    run_id, playbook_id, alert_id, analyst, approved, status, executed_at, simulated_actions_json, summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    result.run_id,
                    result.playbook_id,
                    result.alert_id,
                    result.analyst,
                    1 if result.approved else 0,
                    result.status,
                    result.executed_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    json.dumps(result.simulated_actions),
                    result.summary,
                ),
            )
            cursor.execute(
                """
                INSERT INTO alert_history (
                    alert_id, timestamp, actor, action, field_name, previous_value, new_value, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    result.alert_id,
                    result.executed_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    result.analyst,
                    "playbook_simulated",
                    "playbook",
                    None,
                    result.playbook_id,
                    f"Simulated execution of playbook '{result.playbook_id}' ({result.run_id})",
                ),
            )

    def list_playbook_runs(self, alert_id: Optional[str] = None) -> List[PlaybookExecutionResult]:
        """List historical playbook simulation runs."""
        cursor = self.conn.cursor()
        if alert_id:
            cursor.execute("SELECT * FROM playbook_runs WHERE alert_id = ? ORDER BY executed_at DESC;", (alert_id,))
        else:
            cursor.execute("SELECT * FROM playbook_runs ORDER BY executed_at DESC;")
        rows = cursor.fetchall()
        runs: List[PlaybookExecutionResult] = []
        for row in rows:
            ex_ts = datetime.fromisoformat(row["executed_at"]).replace(tzinfo=timezone.utc)
            runs.append(
                PlaybookExecutionResult(
                    run_id=row["run_id"],
                    playbook_id=row["playbook_id"],
                    alert_id=row["alert_id"],
                    executed_at=ex_ts,
                    analyst=row["analyst"],
                    approved=bool(row["approved"]),
                    status=row["status"],
                    simulated_actions=json.loads(row["simulated_actions_json"]),
                    summary=row["summary"],
                )
            )
        return runs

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
        classification: str = "demo",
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
        clean_classification = classification.strip().lower() if classification else "demo"

        target_alert_ids = list(alert_ids) if alert_ids else []
        for aid in target_alert_ids:
            if not self.get_alert_by_id(aid):
                raise AlertNotFoundError(aid)

        now = datetime.now(timezone.utc).replace(microsecond=0)
        now_str = now.strftime("%Y-%m-%dT%H:%M:%SZ")

        insert_case_sql = """
        INSERT INTO cases (
            case_id, title, summary, description, severity, status,
            assigned_analyst, created_at, updated_at, classification
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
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
                    clean_classification,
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
            classification=clean_classification,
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

    def list_cases(
        self,
        status: Optional[str] = None,
        classification: Optional[str] = None,
    ) -> List[Case]:
        """List cases ordered by creation timestamp descending."""
        clauses = []
        params: List[Any] = []
        if status is not None:
            clean_status = status.strip().lower()
            if clean_status not in VALID_CASE_STATUSES:
                raise InvalidCaseStatusError(clean_status)
            clauses.append("status = ?")
            params.append(clean_status)

        if classification is not None:
            clauses.append("classification = ?")
            params.append(classification.strip().lower())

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

        updated = None
        if "updated_at" in row.keys() and row["updated_at"]:
            try:
                updated = datetime.fromisoformat(row["updated_at"]).replace(tzinfo=timezone.utc)
            except Exception:
                updated = None

        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT event_id FROM alert_events WHERE alert_id = ? ORDER BY event_id ASC;",
            (row["alert_id"],),
        )
        supporting_ids = tuple(r["event_id"] for r in cursor.fetchall())

        status = row["status"] if "status" in row.keys() and row["status"] else "new"
        assigned_to = row["assigned_to"] if "assigned_to" in row.keys() else None
        disposition_reason = row["disposition_reason"] if "disposition_reason" in row.keys() else None
        priority = row["priority"] if "priority" in row.keys() else None
        priority_reason = row["priority_reason"] if "priority_reason" in row.keys() else None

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
            status=status,
            assigned_to=assigned_to,
            disposition_reason=disposition_reason,
            updated_at=updated or created or triggered,
            priority=priority,
            priority_reason=priority_reason,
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
        classification_val = row["classification"] if "classification" in row.keys() and row["classification"] else "demo"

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
            classification=classification_val,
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
