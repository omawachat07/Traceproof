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
             ├────────────────────────────────────────────────┐
             ▼                                                ▼
┌──────────────────────────────────────────┐   ┌──────────────────────────────────────────┐
│     traceproof.investigation Service     │   │      traceproof.validation Engine        │  <-- Milestone 5: Quality evaluation,
│   (TimelineService & IncidentReportGen)  │   │   (ValidationRunner, Confusion Matrix,   │      labeled scenario corpus, precision,
└────────────────────┬─────────────────────┘   │    precision/recall/F1 & benchmarks)     │      recall, F1 & benchmark metrics
                     │                         └────────────────────┬─────────────────────┘
                     ▼                                              ▼
┌─────────────────────────────────────────────────────────────────────────────────────────┐
│                           CLI & Automation Interface                                    │  <-- parse, detect, rules, alert,
│                                                                                         │      case, validate CLI commands
└─────────────────────────────────────────────────────────────────────────────────────────┘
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
│   ├── test_storage.py                 # Tests for SQLite schema, persistence & duplicate handling
│   ├── test_suspicious_process.py      # Unit tests for PROC-001 command-line indicators
│   ├── test_timeline.py                # Tests for chronological evidence timeline & tie-breaking
│   └── test_validation_runner.py       # Tests for validation engine, confusion matrix & metrics (M5)
├── traceproof/
│   ├── __init__.py                     # Package metadata
│   ├── cli.py                          # Unified CLI tool (parse, detect, rules, alert, case, validate)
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

### 4. Detection Validation & Quality Evaluation Workflow (Milestone 5)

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
