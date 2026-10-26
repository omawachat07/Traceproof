# TraceProof 🛡️

**TraceProof** is an open-source cybersecurity detection validation, SOC operations, and incident investigation platform designed to simulate threat behaviors, validate modular detection engineering rules, prioritize alert queues, automate safe advisory response playbooks, correlate multi-alert timelines, and generate reproducible, evidence-linked incident reports.

---

## 🏛️ Architecture Overview

TraceProof uses a decoupled, layered architecture separating log parsing, relational storage, detection evaluation, SOC triage operations, and incident investigation workflows:

```
[ Telemetry Sources (Active Directory, Sysmon, Auditd, Synthetic JSON/JSONL) ]
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                       traceproof.parser Engine                              │  <-- Milestone 1: Schema validation & UTC normalization
└───────────────────────────────────┬─────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                           SecurityEvent Schema                              │  <-- Normalized OCSF/ECS compliant dataclass
└───────────────────────────────────┬─────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                        traceproof.storage (SQLite)                          │  <-- Milestone 2 & 6: Ingestion sources, telemetry runs,
│    (events, alerts, alert_history, ingestion_sources, ingestion_runs,       │      idempotency, and migration-safe relational storage
│          cases, case_alerts, case_notes, playbook_runs)                     │
└───────────────────────────────────┬─────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                       traceproof.detections Engine                          │  <-- Milestone 4: Explainable Detection Rule Pack
│       (AUTH-001, AUTH-002, AUTH-003, PROC-001 & Alert Fingerprinting)       │      (MITRE ATT&CK mapped, configurable thresholds)
└───────────────────────────────────┬─────────────────────────────────────────┘
                                    │
                 ┌──────────────────┼──────────────────┐
                 ▼                  ▼                  ▼
┌─────────────────────────────────┐ ┌────────────────┐ ┌─────────────────────┐
│      traceproof.soc Engine      │ │ traceproof.    │ │ traceproof.         │
│  (Alert Queue, Priority P1-P4,  │ │ investigation  │ │ validation Engine   │  <-- Milestone 5:
│   State Lifecycle, Audit Trail, │ │ (Timeline &    │ │ (ValidationRunner,  │      Quality evaluation,
│   Advisory Safe Playbooks)      │ │  Reporting)    │ │  precision/recall)  │      labeled scenarios
└────────────────┬────────────────┘ └────────┬───────┘ └──────────┬──────────┘
                 │                           │                    │
                 └───────────────────────────┼────────────────────┘
                                             ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                        Unified CLI & SOC Operations                         │  <-- parse, detect, rules, alert, sources,
│                                                                             │      playbook, case, validate CLI commands
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 📂 Project Structure

```
Traceproof Project/
├── data/
│   ├── samples/
│   │   ├── auth_bruteforce_sample.json # Synthetic brute-force leading to login (AUTH-001)
│   │   ├── password_spray_sample.json  # Synthetic horizontal password spray (AUTH-002)
│   │   ├── distributed_auth_sample.json# Synthetic distributed credential attack (AUTH-003)
│   │   └── process_execution_sample.json# Synthetic process execution & telemetry (PROC-001)
│   └── validation/
│       ├── generate_scenarios.py       # Deterministic generator for 32 validation scenarios
│       └── scenarios.json              # Labeled validation corpus (ground-truth expected rule IDs)
├── tests/
│   ├── __init__.py
│   ├── test_auth_sequence.py           # Unit tests for AUTH-001 detection rule & boundaries
│   ├── test_case_management.py         # Tests for case lifecycle, statuses & alert attachment
│   ├── test_cli_workflow.py            # End-to-end tests for CLI commands and workflows
│   ├── test_distributed_auth.py        # Unit tests for AUTH-003 distributed authentication
│   ├── test_engine_integration.py      # Integration tests for engine, deduplication & relationships
│   ├── test_event_parser.py            # Comprehensive tests for valid, missing & invalid fields
│   ├── test_models.py                  # Tests for SecurityEvent schema & serialization
│   ├── test_notes.py                   # Tests for append-only investigation notes
│   ├── test_password_spray.py          # Unit tests for AUTH-002 password spraying
│   ├── test_reporting.py               # Tests for Markdown/JSON reports & overwrite protection
│   ├── test_rule_pack_integration.py   # Integration tests for full detection pack execution
│   ├── test_soc_operations.py          # Tests for SOC lifecycle, queue prioritization, playbooks & M6 migrations
│   ├── test_storage.py                 # Tests for SQLite schema, persistence & duplicate handling
│   ├── test_suspicious_process.py      # Unit tests for PROC-001 command-line indicators
│   ├── test_timeline.py                # Tests for chronological evidence timeline & tie-breaking
│   └── test_validation_runner.py       # Tests for validation engine, confusion matrix & metrics (M5)
├── traceproof/
│   ├── __init__.py                     # Package metadata
│   ├── cli.py                          # Unified CLI tool (parse, detect, rules, alert, sources, playbook, case, validate)
│   ├── detections/
│   │   ├── __init__.py                 # Detection exports
│   │   ├── auth_sequence.py            # Rule AUTH-001: Suspicious Authentication Sequence
│   │   ├── base.py                     # BaseDetectionRule abstract interface & metadata
│   │   ├── distributed_auth.py         # Rule AUTH-003: Distributed Authentication Attempts
│   │   ├── engine.py                   # DetectionEngine orchestrator and execution result
│   │   ├── password_spray.py           # Rule AUTH-002: Password Spraying Indicator
│   │   └── suspicious_process.py       # Rule PROC-001: Suspicious Command-Line Indicator
│   ├── investigation/
│   │   ├── __init__.py                 # Investigation exports
│   │   ├── reporting.py                # IncidentReportGenerator: Markdown & JSON report export
│   │   └── timeline.py                 # TimelineService: Unified chronological evidence correlation
│   ├── models/
│   │   ├── __init__.py                 # Model exports and typed exceptions
│   │   ├── alert.py                    # Explainable Alert model with SHA-256 fingerprinting & SOC fields
│   │   ├── case.py                     # Case model, statuses, and validation exceptions
│   │   ├── event.py                    # Normalized SecurityEvent dataclass
│   │   ├── note.py                     # Append-only CaseNote model
│   │   ├── soc.py                      # SOC lifecycle definitions, history models, ingestion & playbook entities
│   │   └── timeline.py                 # TimelineEvent and CaseTimeline models
│   ├── parser/
│   │   ├── __init__.py
│   │   ├── event_parser.py             # Event parsing, validation, and UTC timestamp normalization
│   │   └── exceptions.py               # Custom parser exceptions (MissingFieldError, etc.)
│   ├── soc/
│   │   ├── __init__.py                 # SOC operations exports
│   │   ├── playbooks.py                # Safe response playbooks (PB-AUTH-001, PB-PROC-001) & simulation engine
│   │   ├── prioritization.py           # Alert queue prioritization matrix (P1-P4) & identity privilege mapping
│   │   └── triage.py                   # SOCTriageService: lifecycle state transitions & case escalation
│   ├── storage/
│   │   ├── __init__.py
│   │   ├── db.py                       # SQLite connection helper & backwards-compatible schema migration
│   │   ├── repository.py               # EventRepository: Ingestion, cases, alert queue, sources & audit history
│   │   └── schema.sql                  # Database schema for events, alerts, cases, runs, sources, playbooks
│   └── validation/
│       ├── __init__.py                 # Validation exports
│       ├── metrics.py                  # Confusion matrix, Precision, Recall, F1 calculations
│       ├── models.py                   # ValidationScenario, ScenarioResult, RuleMetrics, Benchmark
│       ├── reporting.py                # Markdown and JSON validation report export
│       └── runner.py                   # ValidationRunner: scenario loader, engine executor & evaluator
├── pytest.ini                          # Test runner configuration
├── requirements.txt                    # Project dependencies
└── README.md                           # Documentation and setup instructions
```
│   │   ├── case.py                     # Case model, statuses, and validation exceptions
│   │   ├── event.py                    # Normalized SecurityEvent dataclass
│   │   ├── note.py                     # Append-only CaseNote model
│   │   └── timeline.py                 # TimelineEvent and CaseTimeline models
│   ├── parser/
│   │   ├── __init__.py
│   │   ├── event_parser.py             # Event parsing, validation, and UTC timestamp normalization
│   │   └── exceptions.py               # Custom parser exceptions (MissingFieldError, etc.)
│   ├── storage/
│   │   ├── __init__.py
│   │   ├── db.py                       # SQLite connection helper (in-memory & file-backed)
│   │   ├── repository.py               # EventRepository: Ingestion, cases, notes & relations
│   │   └── schema.sql                  # Database schema for events, alerts, cases, notes
│   └── validation/
│       ├── __init__.py                 # Validation exports
│       ├── metrics.py                  # Confusion matrix, Precision, Recall, F1 calculations
│       ├── models.py                   # ValidationScenario, ScenarioResult, RuleMetrics, Benchmark
│       ├── reporting.py                # Markdown and JSON validation report export
│       └── runner.py                   # ValidationRunner: scenario loader, engine executor & evaluator
├── pytest.ini                          # Test runner configuration
├── requirements.txt                    # Project dependencies
└── README.md                           # Documentation and setup instructions
```

---

## 🎯 Detection Engineering Rule Pack (Milestone 4)

Every detection rule in TraceProof implements [`BaseDetectionRule`](file:///c:/Traceproof%20Project/traceproof/detections/base.py) with standardized metadata: stable ID and name, description, intended purpose, default severity, justified MITRE ATT&CK mapping, required event schema fields, and configurable thresholds.

| Rule ID | Rule Name | Severity | MITRE ATT&CK | Target Scope | Description |
|---|---|---|---|---|---|
| **AUTH-001** | Suspicious Authentication Sequence | `Medium` | `T1110.001` (Password Guessing) | `(user, source_ip)` | Multiple failed logins from a single IP followed by a successful login within a short window. |
| **AUTH-002** | Password Spraying Indicator | `Medium` | `T1110.003` (Password Spraying) | `source_ip` | Single source IP attempting failed logins across multiple distinct usernames. |
| **AUTH-003** | Distributed Authentication Attempts | `High` | `T1110.001` / `T1110.003` (Brute Force) | `user` | Repeated failed logins against a single account originating from multiple distinct source IPs. |
| **PROC-001** | Suspicious Command-Line Indicator | `High` | `T1059.001` (PowerShell) | `source_ip`, `user` | Process creation containing explicit suspicious command-line flags (e.g. `-EncodedCommand`, `vssadmin delete shadows`). |

---

### Detailed Rule Specifications

#### 1. AUTH-001: Suspicious Authentication Sequence
- **Intent**: Detect potential credential compromise or brute-force success where an attacker guesses passwords and then gains authenticated access.
- **Default Thresholds**:
  - `min_failures`: 5 attempts
  - `failure_window_seconds`: 60.0 seconds
  - `success_window_seconds`: 300.0 seconds (5 minutes)
- **False-Positive Considerations**: Legitimate user mistyping their password several times before remembering it. The alert cautions that investigation is required rather than claiming definitive compromise.

#### 2. AUTH-002: Password Spraying Indicator
- **Intent**: Detect horizontal credential access where an adversary tests one or few common passwords across many user accounts from a single host to evade account lockouts.
- **Default Thresholds**:
  - `min_distinct_users`: 5 distinct usernames
  - `window_seconds`: 300.0 seconds (5 minutes)
- **False-Positive Considerations**: Vulnerability scanners, penetration tests, or misconfigured corporate synchronization services (e.g., mail clients configured with bad domain-wide credentials).

#### 3. AUTH-003: Distributed Authentication Attempts
- **Intent**: Detect distributed brute-force or credential stuffing attacks against high-value accounts coordinated across botnet nodes, rotating proxy networks, or cloud instances.
- **Default Thresholds**:
  - `min_failures`: 5 failed authentication attempts
  - `min_distinct_ips`: 3 distinct source IP addresses
  - `window_seconds`: 300.0 seconds (5 minutes)
- **False-Positive Considerations**: A legitimate user traveling across mobile towers/VPN connections, or enterprise egress IP pool rotation.

#### 4. PROC-001: Suspicious Command-Line Indicator
- **Intent**: Identify process execution telemetry employing stealth flags, obfuscation, or administrative abuse utilities.
- **Default Thresholds**: Monitored indicator strings: `["-encodedcommand", "-enc ", "-nop -w hidden", "-urlcache", "vssadmin delete shadows"]`.
- **False-Positive Considerations**: Authorized administrative management scripts utilizing encoded PowerShell commands or legitimate backup software managing shadow copies.

---

## 🗄️ Database Tables & Relational Schema

TraceProof uses a normalized SQLite database designed with foreign-key integrity, transactional guarantees, and automatic migration for backwards compatibility:

```
┌──────────────────┐               ┌──────────────────────────────┐
│      events      │               │            alerts            │
├──────────────────┤               ├──────────────────────────────┤
│ PK event_id      │◄──────────┐   │ PK alert_id                  │◄──────────┐
│    timestamp     │           │   │    rule_id                   │           │
│    event_type    │           │   │    rule_name                 │           │
│    action        │           │   │    title                     │           │
│    status        │           │   │    severity (Detector static)│           │
│    user          │           │   │    priority (Operational P1-4)│          │
│    source_ip     │           │   │    status (new, triaged, ...)│           │
│    details_json  │           │   │    assigned_to               │           │
│    raw_event_json│           │   │    disposition_reason        │           │
│    ingested_at   │           │   │    explanation               │           │
└──────────────────┘           │   │    username                  │           │
                               │   │    source_ip                 │           │
                               │   │ UQ fingerprint               │           │
                               │   │    triggered_at              │           │
                               │   │    updated_at                │           │
                               │   └──────────────┬───────────────┘           │
                               │                  │                           │
                               │                  ├──────────────────────┐    │
                               │   ┌──────────────┴───┐                  │    │
                               │   │   alert_events   │                  │    │
                               │   ├──────────────────┤                  │    │
                               └───┤ FK event_id      │                  │    │
                                   │ FK alert_id      ├──────────────────┼────┘
                                   │ PK (alert, event)│                  │
                                   └──────────────────┘                  │
                                             ▲                           │
                                             │                           ▼
┌──────────────────┐               ┌─────────┴────────┐        ┌──────────────────┐
│      cases       │               │   case_alerts    │        │  alert_history   │
├──────────────────┤               ├──────────────────┤        ├──────────────────┤
│ PK case_id       │◄──────────────┤ FK case_id       │        │ PK history_id    │
│    title         │               │ FK alert_id      │        │ FK alert_id      │
│    summary       │               │ PK (case, alert) │        │    action        │
│    status        │               └──────────────────┘        │    field_changed │
│    severity      │                                           │    old_value     │
│    analyst       │               ┌──────────────────┐        │    new_value     │
│    created_at    │               │    case_notes    │        │    actor         │
│    updated_at    │               ├──────────────────┤        │    reason        │
└────────┬─────────┘               │ PK note_id       │        │    created_at    │
         │                         │ FK case_id       │◄───┐   └──────────────────┘
         └────────────────────────►│    analyst       │    │
                                   │    content       │    │
                                   │    created_at    │    │
                                   └──────────────────┘    │
                                                           │
┌──────────────────────┐         ┌──────────────────────┐  │
│  ingestion_sources   │         │    playbook_runs     │  │
├──────────────────────┤         ├──────────────────────┤  │
│ PK source_id         │◄────┐   │ PK run_id            │  │
│    source_name       │     │   │    playbook_id       │  │
│    source_type       │     │   │ FK alert_id          ├──┘
│    format            │     │   │    operator          │
│    description       │     │   │    human_approved    │
│    created_at        │     │   │    status            │
└──────────────────────┘     │   │    steps_json        │
                             │   │    summary           │
┌──────────────────────┐     │   │    started_at        │
│    ingestion_runs    │     │   │    completed_at      │
├──────────────────────┤     │   └──────────────────────┘
│ PK run_id            │     │
│ FK source_id         ├─────┘
│    file_path         │
│    accepted_count    │
│    duplicates_count  │
│    malformed_count   │
│    status            │
│    started_at        │
│    completed_at      │
└──────────────────────┘
```

---

## 🛡️ SOC Operations & Incident Triage (Milestone 6)

Milestone 6 integrates day-to-day Security Operations Center (SOC) operational capabilities directly into TraceProof.

### 1. Alert Lifecycle State Machine
Alerts transition through an audited, deterministic lifecycle with strictly validated state transitions:

```
                  ┌──────────────┐
                  │     new      │
                  └──────┬───────┘
                         │ (Triage / Assignment)
                         ▼
                  ┌──────────────┐
                  │   triaged    │
                  └──────┬───────┘
                         │ (Investigation started)
                         ▼
                  ┌──────────────┐
                  │investigating │
                  └──┬───┬────┬──┘
    ┌────────────────┘   │    └────────────────┐
    ▼                    ▼                     ▼
┌───────────┐     ┌─────────────┐     ┌─────────────────┐
│ escalated │     │  resolved   │     │ false_positive  │
└───────────┘     └─────────────┘     └─────────────────┘
```

- **Valid Transitions**:
  - `new` $\to$ `triaged`, `false_positive`
  - `triaged` $\to$ `investigating`, `escalated`, `resolved`, `false_positive`
  - `investigating` $\to$ `escalated`, `resolved`, `false_positive`
  - `escalated` $\to$ `investigating`, `resolved`, `false_positive`
  - `resolved` $\to$ `investigating` (re-opened upon new evidence)
  - `false_positive` $\to$ `investigating` (re-evaluated rule tuning)
- **Automatic Audit Trail**: All state transitions, analyst assignments, and case escalations are recorded in the append-only `alert_history` table with timestamp, actor, prior value, new value, and disposition rationale.

### 2. Operational Priority Queue vs. Detector Severity
TraceProof cleanly decouples **Detector Severity** from **Operational Priority**:
- **Detector Severity** (`High`, `Medium`, `Low`): An immutable, static property defined by the detection engineering rule based on general threat severity.
- **Operational Priority** (`P1`, `P2`, `P3`, `P4`): A dynamic operational ranking calculated upon alert creation based on contextual evidence, identity privilege, and immediate threat impact:

| Priority | Operational Meaning | Rule & Context Triggers | SLA Target |
|---|---|---|---|
| **P1** | **Critical Incident / Active Threat** | Shadow copy deletion (`vssadmin delete shadows`), credential compromise against privileged identities (`secops_admin`, `admin`, `root`, `svc_*`). | Immediate (< 15 mins) |
| **P2** | **High Urgency Investigation** | High-volume password spray ($\ge 6$ accounts), suspicious file transfer utilities (`certutil -urlcache`), multi-IP brute force against privileged accounts. | High (< 1 hour) |
| **P3** | **Standard Triage Queue** | Standard authentication sequences (`AUTH-001`), single-user distributed brute-force (`AUTH-003`). | Standard (< 4 hours) |
| **P4** | **Informational / Low Priority** | Low-volume informational telemetry or low-severity anomaly alerts. | Routine (< 24 hours) |

### 3. Telemetry Source Health & Ingestion Telemetry
TraceProof tracks data ingestion health across registered log sources without requiring third-party collectors:
- **Source Registry**: Pre-registers expected log sources (e.g. `SRC-CORP-AD`, `SRC-SYSMON-01`) with data format, ingestion method, and active status.
- **Run Telemetry**: Every ingestion records an idempotent `ingestion_runs` entry tracking accepted valid events, duplicates skipped, malformed records dropped, and execution time.

### 4. Safe Response Playbooks (Simulation Engine)
Security response playbooks in TraceProof provide actionable guidance while enforcing **strict non-execution safety invariants**:
- **PB-AUTH-001**: *Suspicious Authentication Response Playbook* (Evidence review $\to$ Out-of-band user verification $\to$ Active session inspection $\to$ Credential invalidation recommendation $\to$ Lateral movement assessment).
- **PB-PROC-001**: *Suspicious Command-Line Response Playbook* (Process lineage $\to$ Script decode & hash verification $\to$ Host isolation recommendation $\to$ Backup & shadow copy integrity check $\to$ Credential theft scoping).
- **Safety Guarantee**: Invariants strictly prohibit running live containment commands, modifying firewall policies, disabling accounts, or killing processes. All steps produce advisory guidance, require explicit human confirmation (`--approve`), and log simulated run records to SQLite.

---

## ⚙️ Setup and Installation

### 1. Prerequisites
- Python 3.10+ (tested on Python 3.14)

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

---

## 🧪 Running Automated Tests

Run the full pytest suite (128 unit and integration tests covering parser, storage, detection pack, validation engine, case management, timeline, reporting, and SOC operations):

```bash
python -m pytest -v
```

### Actual Test Execution Results
```text
============================= test session starts =============================
platform win32 -- Python 3.14.8, pytest-9.1.1, pluggy-1.7.0
rootdir: C:\Traceproof Project
configfile: pytest.ini
testpaths: tests
collected 128 items

tests/test_auth_sequence.py ..........                                   [  7%]
tests/test_case_management.py .........                                  [ 14%]
tests/test_cli_workflow.py .                                             [ 15%]
tests/test_distributed_auth.py ........                                  [ 21%]
tests/test_engine_integration.py ....                                    [ 25%]
tests/test_event_parser.py ..............................                [ 48%]
tests/test_models.py ..                                                  [ 50%]
tests/test_notes.py ....                                                 [ 53%]
tests/test_password_spray.py .........                                   [ 60%]
tests/test_reporting.py ......                                           [ 64%]
tests/test_rule_pack_integration.py ....                                 [ 67%]
tests/test_soc_operations.py .............                               [ 77%]
tests/test_storage.py .....                                              [ 81%]
tests/test_suspicious_process.py ......                                  [ 85%]
tests/test_timeline.py ...                                               [ 88%]
tests/test_validation_runner.py ................                         [100%]

============================= 128 passed in 4.75s =============================
```

---

## 🚀 CLI Command Reference

### 1. Inspect Available Detection Rules
```bash
python -m traceproof.cli rules
```
Output:
```text
[+] TraceProof Detection Rule Pack (4 registered rules):

RULE ID      SEVERITY   MITRE ATT&CK             RULE NAME                          
------------------------------------------------------------------------------------
AUTH-001     MEDIUM     T1110.001 (Password ...  Suspicious Authentication Sequence 
AUTH-002     MEDIUM     T1110.003 (Password ...  Password Spraying Indicator        
AUTH-003     HIGH       T1110.001 (Password ...  Distributed Authentication Attempts
PROC-001     HIGH       T1059.001 (Command a...  Suspicious Command-Line Indicator  
```

### 2. Run Detection Engine on Synthetic Samples

#### Evaluate Entire Rule Pack on Password Spray Dataset:
```bash
python -m traceproof.cli detect data/samples/password_spray_sample.json --db traceproof.db
```
Output:
```text
==============================================================================
[ALERT] Password Spraying Indicator from 203.0.113.88 [MEDIUM]
==============================================================================
  Alert ID             : alt-37dbc2f3c7b4292b
  Rule                 : AUTH-002 - Password Spraying Indicator
  User / Identity      : multiple (6 users: admin, billing, devops...)
  Source IP Address    : 203.0.113.88
  Triggered Timestamp  : 2026-10-26 09:00:45Z
  Observed Failures    : 6
  Targeted Accounts    : 6 distinct usernames (Threshold: >= 5)
  Window Duration      : 40.0s (Threshold: <= 300.0s)
  Supporting Event IDs : evt-spray-001, evt-spray-002, evt-spray-003, evt-spray-004, evt-spray-005, evt-spray-006

  Explanation:
    Observed 6 failed login attempts targeting 6 distinct usernames within 40.0s (configured threshold: >= 5 users in 300s) from source IP '203.0.113.88'.

  Recommended Next Steps:
    Investigate potential horizontal password spraying or automated credential testing from source IP 203.0.113.88. Verify whether targeted accounts share common weak passwords or authentication policies, review firewall logs for additional scanning from this IP, and check if any targeted account subsequently logged in successfully.
==============================================================================
```

#### Evaluate Specific Rule (`--rules` filter):
```bash
python -m traceproof.cli detect data/samples/process_execution_sample.json --rules PROC-001 --db traceproof.db
```

### 3. SOC Alert Queue, Triage & Lifecycle Commands (Milestone 6)

#### View High-Level Alert Queue Summary:
```bash
python -m traceproof.cli alert summary --db traceproof.db
```

#### List & Filter SOC Alert Queue:
```bash
# List all unassigned P1/P2 alerts
python -m traceproof.cli alert list --priority P1 --assigned-to unassigned --db traceproof.db

# Filter by lifecycle status and rule ID with custom sorting
python -m traceproof.cli alert list --status triaged --rule AUTH-001 --sort-by triggered_at --sort-order DESC --db traceproof.db
```

#### View Full Alert Details, Correlated Evidence & Audit Trail:
```bash
python -m traceproof.cli alert view alt-de896660d1d58ce8 --db traceproof.db
```

#### Assign Alert to Analyst (Auto-transitions `new` -> `triaged`):
```bash
python -m traceproof.cli alert assign alt-de896660d1d58ce8 --analyst analyst_bob --reason "Assigned to Tier-2 triage queue" --db traceproof.db
```

#### Update Alert Lifecycle Status with Reason:
```bash
python -m traceproof.cli alert update-status alt-de896660d1d58ce8 --status investigating --analyst analyst_bob --reason "Initiating timeline correlation" --db traceproof.db
```

#### Inspect Append-Only Audit History:
```bash
python -m traceproof.cli alert history alt-de896660d1d58ce8 --db traceproof.db
```

---

### 4. Telemetry Source Registry & Ingestion Health (Milestone 6)

#### Register a Monitored Telemetry Source:
```bash
python -m traceproof.cli sources register --id SRC-CORP-AD --name "Corporate Active Directory" --type synthetic --format json --db traceproof.db
```

#### List Registered Sources:
```bash
python -m traceproof.cli sources list --db traceproof.db
```

#### Ingest Telemetry Associated with Source ID:
```bash
python -m traceproof.cli detect data/samples/auth_bruteforce_sample.json --source-id SRC-CORP-AD --db traceproof.db
```

#### Inspect Ingestion Run Health & Telemetry Metrics:
```bash
python -m traceproof.cli sources runs --source-id SRC-CORP-AD --db traceproof.db
```

---

### 5. Safe Response Playbooks (Milestone 6)

#### List Available Playbooks:
```bash
python -m traceproof.cli playbook list
```

#### Preview Advisory Steps for Playbook:
```bash
python -m traceproof.cli playbook preview PB-AUTH-001
```

#### Simulate Playbook Execution (Requires Explicit Human Approval):
```bash
python -m traceproof.cli playbook simulate PB-AUTH-001 --alert-id alt-de896660d1d58ce8 --analyst analyst_bob --approve --db traceproof.db
```
*(Notice: Execution evaluates all advisory mitigation steps and stores execution telemetry in SQLite without altering any production systems).*

---

### 6. Investigation & Reporting Workflow
```bash
# 1. Create case from alert
python -m traceproof.cli case create --title "Investigate Password Spray Activity" --alert-id alt-37dbc2f3c7b4292b --db traceproof.db

# 2. Add analyst note
python -m traceproof.cli case add-note case-8d951f272ddb "Querying external threat intelligence for IP 203.0.113.88." --db traceproof.db

# 3. View evidence timeline
python -m traceproof.cli case timeline case-8d951f272ddb --db traceproof.db

# 4. Export reproducible report
python -m traceproof.cli case report case-8d951f272ddb --output incident_report.md --db traceproof.db
```

### 7. Detection Validation & Quality Evaluation Workflow (Milestone 5)

The `validate` command runs the deterministic labeled scenario corpus against the actual Detection Engine, verifies expected detections vs. unexpected alerts vs. missed detections, calculates rule-level confusion matrices, and exports comprehensive audit reports.

#### Run Full Validation Suite:
```bash
python -m traceproof.cli validate
```

Actual output:
```text
================================================================================
TraceProof Detection Validation & Quality Evaluation Suite
================================================================================
  Report ID            : VAL-B62ADD75DE
  Evaluation Timestamp : 2026-10-26T08:24:16Z
  Overall Status       : [PASS] (32/32 scenarios passed)
  Scenarios Evaluated  : 32
  Events Evaluated     : 123 (117 valid, 6 dropped malformed)
  Benchmark Runtime    : 3.15 ms (39,103 events/sec)
  Host Environment     : Windows 11 (AMD64), Python 3.14.8

[+] Rule Quality & Specification Adherence Metrics:
RULE ID    RULE NAME                          TP   FP   FN   TN   PRECISION   RECALL     F1      
-------------------------------------------------------------------------------------------------
AUTH-001   Suspicious Authentication Sequen   2    0    0    30   100.0%      100.0%     1.000   
AUTH-002   Password Spraying Indicator        3    0    0    29   100.0%      100.0%     1.000   
AUTH-003   Distributed Authentication Attem   2    0    0    30   100.0%      100.0%     1.000   
PROC-001   Suspicious Command-Line Indicato   5    0    0    27   100.0%      100.0%     1.000   

[!] Note: Synthetic scenario metrics validate specification adherence and boundary conditions.
    They do NOT establish real-world production accuracy or noise immunity.
```

#### Run Validation with Detailed Breakdown (`-v` / `--verbose`):
```bash
python -m traceproof.cli validate -v
```

#### Filter Validation to Specific Rule:
```bash
python -m traceproof.cli validate --rule AUTH-001
```

#### Export Validation Reports (JSON & Markdown):
```bash
python -m traceproof.cli validate --export-json validation_report.json --export-markdown validation_report.md
```

---

## 🔬 Detection Validation Architecture & Quality Metrics (Milestone 5)

### 1. Independent Ground-Truth Evaluation
Expected rule IDs are stored strictly separate from raw event logs in [`data/validation/scenarios.json`](file:///c:/Traceproof%20Project/data/validation/scenarios.json). The [`ValidationRunner`](file:///c:/Traceproof%20Project/traceproof/validation/runner.py) executes the real [`DetectionEngine`](file:///c:/Traceproof%20Project/traceproof/detections/engine.py) against parsed events and never infers expected outcomes from detection results.

### 2. Scenario Taxonomy (32 Labeled Scenarios)
For every registered detection rule (`AUTH-001`, `AUTH-002`, `AUTH-003`, `PROC-001`), the validation suite includes 7 exhaustive boundary categories:
1. **Positive**: Explicit attacks meeting threshold counts and timing parameters.
2. **Negative**: Benign or incomplete patterns that must not trigger the rule.
3. **Near-Miss**: Sub-threshold patterns (e.g. 4 failures instead of 5, or 2 IPs instead of 3).
4. **Exact Boundary**: Boundary conditions matching the exact inclusive edge (e.g. failures spanning exactly $60.0\text{ s}$ or $300.0\text{ s}$).
5. **Outside Window**: Patterns exceeding window limits (e.g. $61.0\text{ s}$ or $305.0\text{ s}$).
6. **Malformed**: Corrupted records (invalid IPs, missing timestamps/users) safely ignored by the parser.
7. **Benign-Lookalike**: Normal human operations that resemble attacks (mistyped password, multi-workstation logins).
8. **Composite & Clean Baseline**: Cross-rule attacks (`AUTH-002` spray followed by `PROC-001` download) and clean enterprise traffic.

### 3. Confusion Matrix & Mathematical Metrics
For each evaluated rule $R$ across $N$ validation scenarios:
- **True Positive ($TP$)**: Scenario ground-truth expects $R$, and rule $R$ fired.
- **False Positive ($FP$)**: Scenario ground-truth does *not* expect $R$, but rule $R$ fired.
- **False Negative ($FN$)**: Scenario ground-truth expects $R$, but rule $R$ failed to fire.
- **True Negative ($TN$)**: Scenario ground-truth does *not* expect $R$, and rule $R$ remained silent.

Mathematical formulations:
$$\text{Precision} = \frac{TP}{TP + FP} \quad (\text{Undefined if } TP + FP = 0)$$
$$\text{Recall} = \frac{TP}{TP + FN} \quad (\text{Undefined if } TP + FN = 0)$$
$$\text{F1 Score} = 2 \cdot \frac{\text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$$

### 4. Local Execution Benchmark
- **Test Corpus**: 32 distinct scenarios, 123 total events (117 valid, 6 dropped malformed).
- **Execution Time**: ~3.0 ms total run duration.
- **Observed Throughput**: ~40,000 events/sec in-memory evaluation.
- **Host Environment**: Windows 11 AMD64, Python 3.14.8.

---

## ⚠️ Limitations & Evidence-Handling Assumptions

1. **Indicator vs. Proof**: A detection rule flags an anomalous pattern meeting threshold requirements. It does not definitively prove malicious intent or successful compromise.
2. **Synthetic Validation Scope**: Detection quality metrics (100% precision/recall on synthetic sets) demonstrate mathematical correctness, deterministic threshold enforcement, and edge-case conformance. They do **not** claim production false positive immunity or resistance against real-world adversarial evasion.
3. **Threshold Boundaries**: In accordance with SIEM best practices, time window boundaries are inclusive (`<= window_seconds`).
4. **Log Integrity**: Event IDs and normalized timestamps are preserved strictly from original sources without synthetic alteration.
5. **Lab-First Platform Scope (Not a Production SIEM)**: TraceProof is an educational, lab-first cybersecurity operations platform designed for detection validation, alert queue triage, and evidence-linked investigations. It does not claim enterprise SIEM scale, distributed agent management, or continuous endpoint kernel monitoring.
6. **Strict Non-Execution Playbook Safety Guardrails**: Response playbooks operate exclusively in an advisory, simulated capacity. TraceProof deliberately and strictly enforces that no live containment commands (e.g. terminating running processes, modifying live firewalls, disabling user accounts, or killing sessions) are ever executed on host systems. All containment steps provide analyst guidance and log simulation audit records only.
