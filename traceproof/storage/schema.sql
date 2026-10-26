-- TraceProof SQLite Database Schema
-- Storage for normalized events, detection alerts, alert-to-event relationships, incident cases, and investigation notes

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    action TEXT NOT NULL,
    status TEXT NOT NULL,
    user TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    destination_ip TEXT,
    source_port INTEGER,
    destination_port INTEGER,
    severity TEXT NOT NULL DEFAULT 'low',
    details_json TEXT,
    raw_event_json TEXT,
    ingested_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_user ON events(user);
CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT,
    explanation TEXT NOT NULL,
    username TEXT NOT NULL,
    source_ip TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_alerts_triggered_at ON alerts(triggered_at);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_id ON alerts(rule_id);
CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint ON alerts(fingerprint);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_assigned_to ON alerts(assigned_to);
CREATE INDEX IF NOT EXISTS idx_alerts_priority ON alerts(priority);

-- Normalized relationship table linking alerts to all supporting events
CREATE TABLE IF NOT EXISTS alert_events (
    alert_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    linked_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
    PRIMARY KEY (alert_id, event_id),
    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE,
    FOREIGN KEY (event_id) REFERENCES events(event_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_alert_events_alert ON alert_events(alert_id);
CREATE INDEX IF NOT EXISTS idx_alert_events_event ON alert_events(event_id);

CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    summary TEXT,
    description TEXT,
    severity TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'open',
    assigned_analyst TEXT DEFAULT 'analyst',
    created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
);

CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);
CREATE INDEX IF NOT EXISTS idx_cases_created_at ON cases(created_at);

CREATE TABLE IF NOT EXISTS case_alerts (
    case_id TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    linked_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
    PRIMARY KEY (case_id, alert_id),
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE,
    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_case_alerts_case ON case_alerts(case_id);
CREATE INDEX IF NOT EXISTS idx_case_alerts_alert ON case_alerts(alert_id);

CREATE TABLE IF NOT EXISTS case_notes (
    note_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    analyst TEXT NOT NULL DEFAULT 'analyst',
    content TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_case_notes_case ON case_notes(case_id);
CREATE INDEX IF NOT EXISTS idx_case_notes_created_at ON case_notes(created_at);

-- SOC Alert Activity and Audit Trail (Milestone 6)
CREATE TABLE IF NOT EXISTS alert_history (
    history_id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    timestamp TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
    actor TEXT NOT NULL DEFAULT 'analyst',
    action TEXT NOT NULL,
    field_name TEXT,
    previous_value TEXT,
    new_value TEXT,
    reason TEXT,
    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_alert_history_alert ON alert_history(alert_id);
CREATE INDEX IF NOT EXISTS idx_alert_history_timestamp ON alert_history(timestamp);

-- Ingestion Source Registry (Milestone 6)
CREATE TABLE IF NOT EXISTS ingestion_sources (
    source_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    source_type TEXT NOT NULL, -- 'file', 'synthetic', 'syslog', 'api'
    format TEXT NOT NULL,      -- 'json', 'jsonl', 'csv'
    description TEXT,
    registered_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
    last_ingested_at TEXT,
    most_recent_status TEXT NOT NULL DEFAULT 'never_run'
);

-- Ingestion Run Telemetry & Health Audit (Milestone 6)
CREATE TABLE IF NOT EXISTS ingestion_runs (
    run_id TEXT PRIMARY KEY,
    source_id TEXT,
    source_path TEXT NOT NULL,
    started_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
    completed_at TEXT,
    status TEXT NOT NULL,      -- 'success', 'partial', 'failed'
    accepted_count INTEGER NOT NULL DEFAULT 0,
    duplicate_count INTEGER NOT NULL DEFAULT 0,
    malformed_count INTEGER NOT NULL DEFAULT 0,
    error_summary TEXT,
    FOREIGN KEY (source_id) REFERENCES ingestion_sources(source_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_ingestion_runs_source ON ingestion_runs(source_id);
CREATE INDEX IF NOT EXISTS idx_ingestion_runs_started ON ingestion_runs(started_at);

-- Safe Response Playbook Simulation Runs (Milestone 6)
CREATE TABLE IF NOT EXISTS playbook_runs (
    run_id TEXT PRIMARY KEY,
    playbook_id TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    analyst TEXT NOT NULL DEFAULT 'analyst',
    approved INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'simulated',
    executed_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
    simulated_actions_json TEXT NOT NULL,
    summary TEXT,
    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_playbook_runs_alert ON playbook_runs(alert_id);
