# TraceProof 🛡️

**TraceProof** is an open-source cybersecurity detection validation and incident investigation platform designed to simulate threat behaviors, validate modular detection engineering rules, correlate multi-alert timelines, and generate reproducible, evidence-linked incident reports for SOC analysts.

---

## 🏛️ Architecture Overview

TraceProof uses a decoupled, layered architecture separating log parsing, relational storage, detection evaluation, and incident investigation workflows:

```
[ Security Log Sources (JSON / JSON Lines) ]
                     │
                     ▼
┌──────────────────────────────────────────┐
│      traceproof.parser Engine            │  <-- Milestone 1: Schema validation & UTC normalization
└────────────────────┬─────────────────────┘
                     │
                     ▼
┌──────────────────────────────────────────┐
│         SecurityEvent Schema             │  <-- Normalized OCSF/ECS compliant dataclass
└────────────────────┬─────────────────────┘
                     │
                     ▼
┌──────────────────────────────────────────┐
│       traceproof.storage (SQLite)        │  <-- Milestone 2: Transactional idempotent ingestion
│  (events, alerts, alert_events, cases)   │
└────────────┬─────────────────────────────┘
             │
             ▼
┌──────────────────────────────────────────┐
│      traceproof.detections Engine        │  <-- Milestone 4: Explainable Detection Rule Pack
│    (AUTH-001, AUTH-002, AUTH-003,        │      (MITRE ATT&CK mapped, configurable thresholds)
│     PROC-001 & Alert Fingerprinting)     │
└────────────┬─────────────────────────────┘
             │
             ▼
┌──────────────────────────────────────────┐
│     traceproof.investigation Service     │  <-- Milestone 3: Cases, append-only notes, unified
│   (TimelineService & IncidentReportGen)  │      evidence timelines & reproducible reporting
└────────────┬─────────────────────────────┘
             │
             ▼
┌──────────────────────────────────────────┐
│         CLI & Presentation Layer         │  <-- parse, detect, rules, alert, case CLI commands
└──────────────────────────────────────────┘
```

---

## 📂 Project Structure

```
Traceproof Project/
├── data/
│   └── samples/
│       ├── auth_bruteforce_sample.json # Synthetic brute-force leading to login (AUTH-001)
│       ├── password_spray_sample.json  # Synthetic horizontal password spray (AUTH-002)
│       ├── distributed_auth_sample.json# Synthetic distributed credential attack (AUTH-003)
│       └── process_execution_sample.json# Synthetic process execution & telemetry (PROC-001)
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
│   ├── test_storage.py                 # Tests for SQLite schema, persistence & duplicate handling
│   ├── test_suspicious_process.py      # Unit tests for PROC-001 command-line indicators
│   └── test_timeline.py                # Tests for chronological evidence timeline & tie-breaking
├── traceproof/
│   ├── __init__.py                     # Package metadata
│   ├── cli.py                          # Unified CLI tool (parse, detect, rules, alert, case)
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
│   │   ├── alert.py                    # Explainable Alert model with SHA-256 fingerprinting
│   │   ├── case.py                     # Case model, statuses, and validation exceptions
│   │   ├── event.py                    # Normalized SecurityEvent dataclass
│   │   ├── note.py                     # Append-only CaseNote model
│   │   └── timeline.py                 # TimelineEvent and CaseTimeline models
│   ├── parser/
│   │   ├── __init__.py
│   │   ├── event_parser.py             # Event parsing, validation, and UTC timestamp normalization
│   │   └── exceptions.py               # Custom parser exceptions (MissingFieldError, etc.)
│   └── storage/
│       ├── __init__.py
│       ├── db.py                       # SQLite connection helper (in-memory & file-backed)
│       ├── repository.py               # EventRepository: Ingestion, cases, notes & relations
│       └── schema.sql                  # Database schema for events, alerts, cases, notes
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

## 🗄️ Database Tables & Relationships

```
┌──────────────────┐               ┌──────────────────┐
│      events      │               │      alerts      │
├──────────────────┤               ├──────────────────┤
│ PK event_id      │◄──────────┐   │ PK alert_id      │◄──────────┐
│    timestamp     │           │   │    rule_id       │           │
│    event_type    │           │   │    rule_name     │           │
│    action        │           │   │    title         │           │
│    status        │           │   │    severity      │           │
│    user          │           │   │    explanation   │           │
│    source_ip     │           │   │    username      │           │
│    details_json  │           │   │    source_ip     │           │
│    raw_event_json│           │   │ UQ fingerprint   │           │
└──────────────────┘           │   └──────────────────┘           │
                               │                                  │
                               │   ┌──────────────────┐           │
                               │   │   alert_events   │           │
                               │   ├──────────────────┤           │
                               └───┤ FK event_id      │           │
                                   │ FK alert_id      ├───────────┘
                                   │ PK (alert, event)│
                                   └──────────────────┘
                                             ▲
                                             │
┌──────────────────┐               ┌─────────┴────────┐
│      cases       │               │   case_alerts    │
├──────────────────┤               ├──────────────────┤
│ PK case_id       │◄──────────────┤ FK case_id       │
│    title         │               │ FK alert_id      │
│    summary       │               │ PK (case, alert) │
│    status        │               └──────────────────┘
│    severity      │
│    analyst       │               ┌──────────────────┐
│    created_at    │               │    case_notes    │
│    updated_at    │               ├──────────────────┤
└────────┬─────────┘               │ PK note_id       │
         │                         │ FK case_id       │◄──────────┘
         └────────────────────────►│    analyst       │
                                   │    content       │
                                   │    created_at    │
                                   └──────────────────┘
```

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

Run the full pytest suite (100 unit and integration tests covering all 4 rules, storage, cases, timeline correlation, reporting, and CLI):

```bash
python -m pytest
```

### Actual Test Execution Results
```text
============================= test session starts =============================
platform win32 -- Python 3.14.8, pytest-9.1.1, pluggy-1.7.0
rootdir: C:\Traceproof Project
configfile: pytest.ini
testpaths: tests
collected 100 items

tests/test_auth_sequence.py ..........                                   [ 10%]
tests/test_case_management.py .........                                  [ 19%]
tests/test_cli_workflow.py .                                             [ 20%]
tests/test_distributed_auth.py ........                                  [ 28%]
tests/test_engine_integration.py ....                                    [ 32%]
tests/test_event_parser.py ..............................                [ 62%]
tests/test_models.py ..                                                  [ 64%]
tests/test_notes.py ....                                                 [ 68%]
tests/test_password_spray.py .........                                   [ 77%]
tests/test_reporting.py ......                                           [ 83%]
tests/test_rule_pack_integration.py ....                                 [ 87%]
tests/test_storage.py .....                                              [ 92%]
tests/test_suspicious_process.py ......                                  [ 98%]
tests/test_timeline.py ...                                               [100%]

============================= 100 passed in 0.77s =============================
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

### 3. Investigation & Reporting Workflow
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

---

## ⚠️ Limitations & Evidence-Handling Assumptions

1. **Indicator vs. Proof**: A detection rule flags an anomalous pattern meeting threshold requirements. It does not definitively prove malicious intent or successful compromise.
2. **Threshold Boundaries**: In accordance with SIEM best practices, time window boundaries are inclusive (`<= window_seconds`).
3. **Log Integrity**: Event IDs and normalized timestamps are preserved strictly from original sources without synthetic alteration.
