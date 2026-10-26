# TraceProof 🛡️

**TraceProof** is an open-source cybersecurity detection validation, SOC operations, and incident investigation platform designed to simulate threat behaviors, validate modular detection engineering rules, prioritize alert queues, automate safe advisory response playbooks, correlate multi-alert timelines, and generate reproducible, evidence-linked incident reports.

> [!NOTE]
> **Project Status:** Prepared for GitHub publication and future deployment. Currently verified and running as a local-first platform on Windows (bound strictly to `127.0.0.1`). Not yet publicly deployed to cloud infrastructure.

> **Project Governance & Engineering Documentation:**  
> - 🗺️ **[Project Roadmap & Milestone Verification Matrix](docs/PROJECT_ROADMAP.md)** (Milestones 9 through 14)  
> - 🔒 **[Security Controls & Least-Privilege Specification](docs/SECURITY_CONTROLS.md)** (RBAC, isolation, & collector controls)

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
├── frontend/                           # React 19 + TypeScript + Vite + Tailwind CSS v4 SPA
│   ├── src/
│   │   ├── api/
│   │   │   ├── client.ts               # Typed REST API client & error handling
│   │   │   └── types.ts                # TypeScript interfaces matching FastAPI schemas
│   │   ├── components/
│   │   │   ├── common/                 # PriorityBadge, SeverityBadge, StatusBadge, MetricCard, EmptyState
│   │   │   └── layout/                 # AppShell, Header, Sidebar
│   │   ├── pages/
│   │   │   ├── OverviewPage.tsx        # Security Operations Dashboard (KPIs, active telemetry, charts)
│   │   │   ├── AlertQueuePage.tsx      # Triage queue with multi-filtering, sorting & quick actions
│   │   │   ├── AlertDetailPage.tsx     # Deep-dive forensic view, thresholds, correlated raw JSON & audit log
│   │   │   ├── CasesPage.tsx           # Incident case management & modal creation
│   │   │   ├── CaseDetailPage.tsx      # Chronological timeline, analyst notes & report export
│   │   │   ├── DetectionCenterPage.tsx # MITRE ATT&CK rule catalogue, confusion matrix & validation benchmark
│   │   │   ├── TelemetrySourcesPage.tsx# Ingestion feeds, preset samples, file uploads & run history
│   │   │   └── PlaybooksPage.tsx       # Advisory incident playbooks with safety guardrails & simulation
│   │   ├── App.tsx                     # Top-level state, routing, and toast notification container
│   │   └── main.tsx                    # Entry point & React DOM mount
│   ├── package.json
│   ├── tsconfig.json
│   └── vite.config.ts
├── traceproof/                         # Python Backend Engine & API
│   ├── api/                            # FastAPI REST API Layer (Milestone 7)
│   │   ├── __init__.py
│   │   ├── app.py                      # FastAPI application factory & CORS configuration
│   │   ├── config.py                   # Server settings & environment configuration
│   │   ├── deps.py                     # Dependency injection providers for repos & services
│   │   ├── schemas.py                  # Pydantic v2 request/response schemas
│   │   └── routes/
│   │       ├── alerts.py               # Alert listing, detail, status updates, assignment & history
│   │       ├── cases.py                # Case CRUD, alert linking, timelines, notes & reports
│   │       ├── detections.py           # Rule catalogue listing & benchmark validation runner
│   │       ├── health.py               # Service health check & database target
│   │       ├── overview.py             # Global SOC summary & telemetry metrics
│   │       ├── playbooks.py            # Playbook catalogue listing & safe execution simulator
│   │       └── sources.py              # Log source registry & sample/file ingestion
│   ├── detections/                     # Explainable Detection Engine & Rulepack
│   │   ├── auth_sequence.py            # Rule AUTH-001: Suspicious Authentication Sequence
│   │   ├── base.py                     # BaseDetectionRule abstract interface & metadata
│   │   ├── distributed_auth.py         # Rule AUTH-003: Distributed Authentication Attempts
│   │   ├── engine.py                   # DetectionEngine orchestrator
│   │   ├── password_spray.py           # Rule AUTH-002: Password Spraying Indicator
│   │   └── suspicious_process.py       # Rule PROC-001: Suspicious Command-Line Indicator
│   ├── investigation/                  # Case timelines & Markdown/JSON reporting
│   │   ├── reporting.py                # IncidentReportGenerator
│   │   └── timeline.py                 # TimelineService
│   ├── models/                         # Normalized SecurityEvent, Alert, Case, and SOC entities
│   ├── parser/                         # Event parser & UTC timestamp normalization
│   ├── soc/                            # SOC lifecycle, priority scoring & safe playbooks
│   ├── storage/                        # SQLite repository, schema & migrations
│   └── validation/                     # Detection validation suite & confusion matrix calculator
├── data/
│   ├── samples/                        # Synthetic labeled datasets for AUTH-001, 002, 003, PROC-001
│   └── validation/                     # Deterministic labeled validation corpus (32 scenarios)
├── tests/
│   ├── test_api.py                     # Automated TestClient tests for all REST API endpoints
│   ├── test_auth_sequence.py           # Unit tests for AUTH-001
│   ├── test_case_management.py         # Tests for case lifecycle & alert association
│   ├── test_cli_workflow.py            # CLI integration tests
│   ├── test_distributed_auth.py        # Unit tests for AUTH-003
│   ├── test_engine_integration.py      # Detection engine integration tests
│   ├── test_event_parser.py            # Event parser tests
│   ├── test_models.py                  # Dataclass serialization tests
│   ├── test_notes.py                   # Analyst note persistence tests
│   ├── test_password_spray.py          # Unit tests for AUTH-002
│   ├── test_reporting.py               # Incident report export tests
│   ├── test_rule_pack_integration.py   # Rule pack integration tests
│   ├── test_soc_operations.py          # SOC triage & playbook tests
│   ├── test_storage.py                 # SQLite storage & idempotency tests
│   ├── test_suspicious_process.py      # Unit tests for PROC-001
│   ├── test_timeline.py                # Chronological timeline tests
│   └── test_validation_runner.py       # Quality metrics & benchmark tests
├── pytest.ini                          # Test configuration (136 tests passing)
├── requirements.txt                    # Python dependencies
└── README.md                           # Documentation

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
- **Python**: 3.10+ (tested on Python 3.12, 3.14 AMD64)
- **Node.js**: 18+ & npm (for React 19 frontend)
- **Operating System**: Windows 10/11 or Windows Server (for live Windows Event Log monitoring; Linux/macOS supported for synthetic telemetry, CLI, and web UI)

### 2. Install Dependencies
```bash
# Python dependencies
pip install -r requirements.txt

# Frontend dependencies
cd frontend
npm install
cd ..
```

### 3. Unified Local Launcher (Recommended)
TraceProof includes a single-command local launcher that verifies prerequisites, checks SQLite database migrations, inspects Windows Event Log channel permissions, and starts both backend (`127.0.0.1:8000`) and frontend (`127.0.0.1:5173`) with graceful shutdown on `Ctrl+C`:

```bash
# Via Python:
python start_traceproof.py

# Or via Windows Command Prompt / Double-Click:
run_local.bat
```

---

## 🧪 Running Automated Tests

Run the full pytest suite (199 unit, integration, and security baseline tests covering parser, storage, detection pack, validation engine, case management, timeline, reporting, SOC operations, account security, Windows collector, detection reliability, and end-to-end workflows):

```bash
python -m pytest tests/ -v
```

### Actual Test Execution Results
```text
============================= test session starts =============================
platform win32 -- Python 3.14.8, pytest-9.1.1, pluggy-1.7.0
rootdir: C:\Traceproof Project
configfile: pytest.ini
collected 199 items

tests/test_account_system.py ...............                             [  7%]
tests/test_api.py .........                                              [ 12%]
tests/test_auth_sequence.py ..........                                   [ 17%]
tests/test_case_management.py .........                                  [ 21%]
tests/test_cli_workflow.py .                                             [ 22%]
tests/test_data_integrity.py .....                                       [ 24%]
tests/test_detection_quality_reliability.py ...............              [ 32%]
tests/test_distributed_auth.py ........                                  [ 36%]
tests/test_end_to_end_soc_workflow.py ..                                 [ 37%]
tests/test_engine_integration.py ....                                    [ 39%]
tests/test_event_parser.py ..............................                [ 54%]
tests/test_local_collector.py .....                                      [ 56%]
tests/test_models.py ..                                                  [ 57%]
tests/test_notes.py ....                                                 [ 59%]
tests/test_password_spray.py .........                                   [ 64%]
tests/test_reporting.py ......                                           [ 67%]
tests/test_rule_pack_integration.py ....                                 [ 69%]
tests/test_security_baseline.py ................                         [ 77%]
tests/test_soc_operations.py .............                               [ 84%]
tests/test_storage.py .....                                              [ 86%]
tests/test_suspicious_process.py ......                                  [ 89%]
tests/test_timeline.py ...                                               [ 91%]
tests/test_validation_runner.py ................                         [100%]

====================== 199 passed, 2 warnings in 28.5s =======================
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

## 🌐 SOC Web Interface & REST API (Milestone 7)

Milestone 7 brings a full interactive Web Interface and FastAPI REST API to TraceProof. The platform retains 100% deterministic, evidence-backed security operations without any generative AI, LLMs, or black-box agents. All findings, metrics, and incident reports originate deterministically from the Python detection engine, SQLite database, and validation runner.

### 💻 Tech Stack
- **Frontend**: React 19, TypeScript with strict typing, Vite, Tailwind CSS v4, Motion for React (`motion/react`), Lucide React icons.
- **Backend**: Python FastAPI with Pydantic v2 validation, CORS middleware, and dependency injection providers.
- **Storage**: SQLite with WAL mode, parameterized queries, and threadpool concurrency support.

---

### 📋 Prerequisites & Local Requirements

- **Operating System**: Windows 10 or Windows 11 (AMD64).
- **Python**: Python 3.10 or higher (tested and verified on Python 3.14.8 AMD64).
- **Node.js & npm**: Node.js 18+ (tested on Node.js v22.14.0) and npm.
- **Network Interface**: Bound strictly to local loopback (`127.0.0.1`). External network exposure is disabled.

---

### 🚀 Getting Started

#### Option A: Unified Local Launcher (Recommended)

TraceProof includes a local supervisor script that verifies prerequisites, checks the local SQLite database, probes Windows event collector permissions, and starts both backend and frontend services bound strictly to `127.0.0.1`:

```powershell
# Using Python
python start_traceproof.py

# Or via Windows batch launcher
run_local.bat
```

Services initialized:
- **Web Console UI**: `http://127.0.0.1:5173`
- **REST API Backend**: `http://127.0.0.1:8000/api/v1/health`
- **Interactive Documentation**: `http://127.0.0.1:8000/docs`

---

#### Option B: Manual Service Startup

##### 1. Backend Setup & API Server
```powershell
# Install Python dependencies
pip install -r requirements.txt

# Start FastAPI server on port 8000 bound to loopback
python -m uvicorn traceproof.api.app:app --host 127.0.0.1 --port 8000
```

##### 2. Frontend Setup & Web UI
```powershell
# Navigate to frontend directory
cd frontend

# Install Node dependencies
npm install

# Start Vite development server (proxies /api to 127.0.0.1:8000)
npm run dev -- --host 127.0.0.1 --port 5173
```

##### 3. Building Frontend for Production
```powershell
cd frontend
npm run build
```
Generates a strictly typechecked, optimized SPA bundle in `frontend/dist/` with zero TypeScript errors.

---

### 🔐 Local Administrator Credential Management

TraceProof enforces a local-only credential lifecycle. Passwords are never stored in plaintext, returned in API responses, or committed to Git. Passwords are authenticated using salted, memory-hard `scrypt` hashes.

From the project root directory (`C:\Traceproof Project`):

#### 1. Check Administrator Status
```powershell
python -m traceproof admin status
```
Inspects account existence, email, active status, and first-login password change requirements without revealing secrets.

#### 2. Initialize Initial Administrator Account
```powershell
python -m traceproof admin init
```
Prompts for initial administrator credentials using secure masked terminal input (`getpass`). Enforces a password change at first web login by default (append `--no-must-change` to disable).

#### 3. Rotate Administrator Password
```powershell
python -m traceproof admin reset-password
```
Interactively rotates the administrator password without data loss, invalidating all existing active sessions while preserving cases, alerts, and telemetry.

---

### 🖥️ Interactive Web Views

#### 1. Security Operations Overview (`/`)
- Real-time KPI metric cards (Active Alerts, Unassigned Triage Queue, Open Incident Cases, Active Telemetry Feeds).
- Global priority distribution bar (`P1 Critical` to `P4 Low`).
- SOC Alert lifecycle state breakdown (`new`, `triaged`, `investigating`, `escalated`, `resolved`, `false_positive`).
- One-click synthetic sample ingestion from empty queue state.
- Recent alerts table and telemetry run history.

#### 2. SOC Alert Triage Queue (`/alerts`)
- Multi-filter search bar supporting query filtering by Username, Source IP, Rule ID, Severity, Priority, and Assignee.
- Quick Assign modal to assign lead analysts and log disposition reasons to append-only audit history.
- Quick Triage modal to transition lifecycle statuses (`investigating`, `escalated`, `resolved`, `false_positive`).
- Sorting by Triggered Timestamp, Severity, or Priority.

#### 3. Forensic Alert Detail (`/alerts/:id`)
- Deep forensic inspection view with breadcrumbs and direct links to generated cases and playbooks.
- Configured vs. observed threshold diff comparison card.
- Correlated security event timeline with interactive raw JSON syntax inspector.
- Evidence-backed explanation and recommended SOC next steps.
- Append-only audit history displaying previous vs. new values, actors, and reasons.
- Direct "Escalate to Incident Case" modal pre-populating title, summary, and linked alert IDs.

#### 4. Incident Cases & Evidence Timeline (`/cases`)
- Case management cards displaying status, severity, associated alert count, and notes count.
- Modal to create new investigation cases with initial alerts.
- Dedicated Case Detail view with 3 interactive tabs:
  - **Timeline Tab**: Chronological multi-alert event correlation with microsecond tie-breaking and linked rule badges.
  - **Analyst Notes Tab**: Real-time collaborative note feed with analyst attribution.
  - **Report Tab**: Instant on-screen Markdown and JSON report viewer with download buttons for offline delivery.

#### 5. Detection Engineering & Quality Center (`/detections`)
- Catalogue of registered detection rules (`AUTH-001`, `AUTH-002`, `AUTH-003`, `PROC-001`) with MITRE ATT&CK techniques, threshold configurations, required fields, and explanation templates.
- One-click "Run Validation Suite" button executing the in-memory benchmark runner.
- Live confusion matrix displaying True Positives (TP), True Negatives (TN), False Positives (FP), False Negatives (FN), Precision (100%), Recall (100%), and F1 Score (1.000).
- Scenario-by-scenario results table across 32 deterministic scenarios with rule and status filters.

#### 6. Telemetry Sources & Ingestion Pipeline (`/sources`)
- Registry of monitored log sources (Authentication collectors, Endpoint Sysmon, CloudTrail).
- "Register Source" modal configuring format (JSON / JSONL) and source types.
- "Ingest Telemetry" modal supporting built-in synthetic presets (`auth_bruteforce`, `password_spray`, `distributed_auth`, `process_execution`) or custom file upload (up to 5MB).
- Real-time ingestion result banner showing accepted count, deduplicated count, and generated alerts.
- Tamper-evident ingestion run history audit log.

#### 7. Safe Incident Playbooks (`/playbooks`)
- Standard Operating Playbooks (`PB-AUTH-001`, `PB-PROC-001`) with ordered response pipelines.
- Guaranteed safety guardrail: all containment actions are simulated (`live_action_prevented: true`).
- Simulation execution modal requiring target alert selection, operator sign-off, and explicit human approval checkbox (`--approve`).
- Step execution breakdown displaying advisory guidance and simulation confirmation.

---

## 🧪 Automated Test Suite (228 Tests Passing)

TraceProof maintains a comprehensive test suite across the entire Python engine, SQLite storage layer, detection rulepack, validation runner, account system, security baseline, detection quality boundaries, collector permissions, and local Windows event collector.

Run the test suite:
```powershell
python -m pytest tests/
```
Actual output:
```text
====================== 228 passed, 3 warnings in 37.3s =======================
```

---

## 🪟 Local Windows Event Log Monitoring & Optional Permission Setup

TraceProof incorporates an automatic, local-first Windows Event Log collector (`traceproof.collector.windows_events.WindowsEventCollector`) that queries operating-system security telemetry directly via PowerShell/Win32 APIs.

### 1. Operating Mode Guardrails: Public Demo vs Local Monitoring

TraceProof enforces a strict separation between public demonstrations and privileged local monitoring:

- **Public Demo Mode (`TRACEPROOF_OPERATING_MODE=public_demo`) [Default]**:
  All unconfigured deployments default to Public Demo Mode. Host-level Windows permission configuration actions are strictly disabled and return `HTTP 403 Forbidden` (`detail="Administrative Windows configuration changes are disabled in Public Demo Mode"`).
- **Local Monitoring Mode (`TRACEPROOF_OPERATING_MODE=local_monitoring`)**:
  Enabled through explicit environment variable configuration on the monitored Windows host (`start_traceproof.py` configures this for local execution). Permits authorized administrators to configure read-only access to restricted channels.

### 2. Two-Layer Authorization Architecture

When configuring read access to restricted event channels (such as `Security`):
1. **Application Layer (TraceProof Admin Challenge)**:
   The operator must authenticate in-app with valid TraceProof administrator credentials. The backend verifies salted `scrypt` hashes, checks account status, enforces rate limiting, and issues a 60-second single-use authorization token.
2. **Operating System Layer (Native Windows UAC Elevation)**:
   Once authorized in TraceProof, the user confirms the exact target channel and least-privilege group membership (`Event Log Readers`). Windows then interactively displays its native User Account Control (UAC) elevation prompt. **Zero Windows OS credentials are ever solicited, stored, or processed by TraceProof.**

### 3. Monitored Event Channels & Event IDs

| Channel | Monitored Event IDs | Security Purpose | Required Privileges |
|---|---|---|---|
| **`Windows PowerShell`** | `400`, `600` | Engine startup, provider lifecycle, CLI command line inspection (`PROC-001`) | Standard User (Accessible) |
| **`Microsoft-Windows-PowerShell/Operational`** | `4104` | Detailed script block logging and obfuscated payload execution (`PROC-001`) | Standard User (Accessible) |
| **`System`** | `7045` | New Windows service creation and persistence indicators | Standard User (Accessible) |
| **`Security`** | `4624`, `4625`, `4688`, `5156` | Successful logons, failed logons, process creation, network connections (`AUTH-001`, `002`, `003`, `PROC-001`) | `Event Log Readers` or Admin |

### 4. Least-Privilege Manual Setup Alternative

If the operator prefers manual configuration rather than the in-app UAC flow:

```powershell
# Run ONCE in an elevated (Run as Administrator) PowerShell console:
net localgroup "Event Log Readers" $env:USERNAME /add
```
*Note: After running this command, sign out and sign back in to apply the updated Windows group membership token.*

### 3. Enabling Audit Policies for Windows Security Telemetry

To ensure Windows emits logon failures and process creation command lines into the Event Log, configure the local audit policy:

```powershell
# 1. Enable Logon and Logoff Auditing (Events 4624, 4625):
auditpol /set /subcategory:"Logon" /success:enable /failure:enable

# 2. Enable Process Creation Auditing (Event 4688):
auditpol /set /subcategory:"Process Creation" /success:enable

# 3. Include command-line arguments in Process Creation events:
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f

# 4. Enable PowerShell Script Block Logging (Event 4104):
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f
```

---

## 🔄 Git Synchronization & Automatic Upstream Push Workflow

TraceProof supports automatic local-to-remote synchronization upon successful local commits.

### 1. Version-Controlled Post-Commit Hook (`.githooks/post-commit`)

A lightweight POSIX hook located at [`.githooks/post-commit`](file:///c:/Traceproof%20Project/.githooks/post-commit) executes immediately after every successful local commit:
- Pushes the current active branch (e.g. `main`) to `origin`.
- Does **not** auto-stage or commit partially written files. Commits remain deliberate snapshots.
- Never force-pushes (`git push` without `-f`).
- If network or authentication fails, the commit remains safe locally, and instructions on retrying the push are clearly reported.
- Never prints or leaks secrets/credentials.

### 2. Enabling Hooks on a New Clone

> [!NOTE]
> Git hooks are stored locally and are **machine-specific**. They are intentionally ignored by default in new clones for security reasons. To activate the hook in any clone, run:
> ```powershell
> git config core.hooksPath .githooks
> # Or using the helper script:
> .\sync_repo.ps1 -SetupHooks
> ```

### 3. Repository Helper Commands (`sync_repo.ps1`)

Use the included PowerShell helper script for routine repository workflows:

```powershell
# 1. Check repository branch, remote, hook configuration, and staged status
.\sync_repo.ps1 -Status

# 2. Stage changes and commit (triggers automatic push via post-commit hook)
git add <files>
.\sync_repo.ps1 -Commit -Message "feat: descriptive commit message"

# 3. Manually push or retry a failed push
.\sync_repo.ps1 -Push
```

---

## 💾 Database Backup, Restore, and Disaster Recovery Procedures (Milestone 14)

TraceProof stores all operational telemetry, alerts, cases, timelines, notes, and audit history in a local SQLite 3 database (`traceproof.db`) configured in Write-Ahead Logging (WAL) mode.

### 1. Online Database Backup SOP

Because SQLite WAL mode permits concurrent reads and writes, perform backups using SQLite's online backup API or CLI `.backup` command to avoid file corruption or locking:

```bash
# Method A: Using SQLite CLI
sqlite3 traceproof.db ".backup 'backups/traceproof_backup_$(Get-Date -Format yyyyMMdd_HHmmss).db'"

# Method B: Using Python online backup script
python -c "
import sqlite3, shutil, datetime
src = sqlite3.connect('traceproof.db')
dst = sqlite3.connect(f'traceproof_backup_{datetime.datetime.now().strftime(\"%Y%m%d_%H%M%S\")}.db')
src.backup(dst)
dst.close()
src.close()
print('[+] Online backup completed successfully.')
"
```

### 2. Backup Integrity Verification
Always verify the integrity of the backup copy before archiving:
```bash
sqlite3 traceproof_backup.db "PRAGMA integrity_check;"
# Output must be: "ok"
```

### 3. Disaster Recovery & Restoration SOP
To restore TraceProof from a backup:
1. Stop TraceProof services (`Ctrl+C` in launcher console).
2. Archive the corrupted database and WAL files:
   ```bash
   move traceproof.db traceproof.db.corrupted
   if exist traceproof.db-wal move traceproof.db-wal traceproof.db-wal.corrupted
   if exist traceproof.db-shm move traceproof.db-shm traceproof.db-shm.corrupted
   ```
3. Copy the verified backup into place:
   ```bash
   copy traceproof_backup.db traceproof.db
   ```
4. Run the startup launcher: `python start_traceproof.py`. Migrations will automatically verify tables and schema versions.

---

## 🔒 Local-First Architecture & Network Isolation Guarantees (Milestone 14)

TraceProof is designed and engineered strictly for **local-first deployment** on the computer being monitored:

- **Loopback Binding (`127.0.0.1`)**: The FastAPI server and Vite dev server bind strictly to `127.0.0.1` (loopback). They do not listen on `0.0.0.0` or expose management endpoints to external network interfaces.
- **CORS Hardening**: CORS policies strictly whitelist local loopback origins (`http://localhost:5173`, `http://127.0.0.1:5173`, `http://localhost:3000`, `http://127.0.0.1:3000`). Wildcards (`*`) are disallowed when credentials are supported.
- **Session Security**: Session cookies (`traceproof_session`) enforce `HttpOnly` (mitigating XSS theft) and `SameSite=Lax` (mitigating CSRF). In production environments (`TRACEPROOF_ENV=production`), `Secure` cookies are enforced.
- **No Multi-Tenancy**: The platform operates as a dedicated single-tenant host monitor. Private cases and forensic timelines are strictly isolated from unauthenticated visitors via server-side BOLA/IDOR authorization guards.

---

## 📋 Operational Risk Register

| Risk ID | Category | Risk Description | Severity | Platform Mitigation & Safeguards |
|---|---|---|---|---|
| **RSK-01** | Privacy / Data Exposure | Accidental exposure of private host security telemetry to public demo visitors. | **High** | Server-side role dependency (`require_analyst_permission`) and explicit `classification="private"` checks returning 404 Not Found on all private cases, notes, timelines, and reports for unauthenticated callers. |
| **RSK-02** | System Integrity | Accidental execution of destructive remediation actions (process termination, account lock). | **High** | Architectural invariant: all playbooks (`PB-AUTH-001`, `PB-PROC-001`) are strictly advisory simulations (`live_execution_prevented: true`). No destructive system commands exist in the codebase. |
| **RSK-03** | Privilege Escalation | Web application running as Administrator introducing local elevation vulnerabilities. | **High** | Least-privilege collector design: Windows Event Log collection operates under standard user tokens using group membership in `Event Log Readers`. No administrator rights required for server operation. |
| **RSK-04** | Telemetry Storm / DoS | Host event burst overflowing memory or SQLite lock contention during large volume spikes. | **Medium** | Incremental record-ID watermarking in SQLite, 3-second polling interval with bounded batch slices (`slice_size=50`), and WAL journal mode supporting non-blocking concurrent readers. |
| **RSK-05** | Clock Drift / Skew | Local system clock alterations causing detection windows (`<= 60s`, `<= 300s`) to miscalculate. | **Low** | All event timestamps normalized immediately to UTC ISO-8601 at ingestion; time delta calculations operate on UTC epoch seconds. |
| **RSK-06** | Evasion / Obfuscation | Adversary using unmonitored command switches or variable encoding to bypass string detection. | **Medium** | Normalized case-insensitive matching across known indicator flags; transparently documented in rule specifications that indicator matching is not a substitute for behavioral EDR. |

---

## ⚠️ Limitations & Evidence-Handling Assumptions

1. **Indicator vs. Proof**: A detection rule flags an anomalous pattern meeting threshold requirements. It does not definitively prove malicious intent or successful compromise.
2. **Synthetic Validation Scope**: Detection quality metrics (100% precision/recall on synthetic sets) demonstrate mathematical correctness, deterministic threshold enforcement, and edge-case conformance. They do **not** claim production false positive immunity or resistance against real-world adversarial evasion.
3. **Threshold Boundaries**: In accordance with SIEM best practices, time window boundaries are inclusive (`<= window_seconds`).
4. **Log Integrity**: Event IDs and normalized timestamps are preserved strictly from original sources without synthetic alteration.
5. **Lab-First Platform Scope (Not an Enterprise EDR)**: TraceProof is an educational, lab-first cybersecurity operations platform designed for detection validation, alert queue triage, and evidence-linked investigations. It does not claim enterprise SIEM scale, distributed agent management, or continuous endpoint kernel monitoring.
6. **Strict Non-Execution Playbook Safety Guardrails**: Response playbooks operate exclusively in an advisory, simulated capacity. TraceProof deliberately and strictly enforces that no live containment commands (e.g. terminating running processes, modifying live firewalls, disabling user accounts, or killing sessions) are ever executed on host systems. All containment steps provide analyst guidance and log simulation audit records only.
7. **Local Host Monitoring vs. Cloud Hosting**: The live Windows Event Log collector requires direct local execution on a Windows host. When deployed in cloud container environments (e.g., Linux containers), live Windows event channels are not present, and TraceProof functions via synthetic file/stream ingestion feeds.
8. **Windows Security Log Access Boundary**: Reading Windows `Security` audit events requires least-privilege membership in the local `Event Log Readers` group or interactive Windows UAC elevation. TraceProof will never attempt to bypass Windows security controls.

---

## 🏁 Final Milestone Verification Matrix (Milestones 10–14)

| Milestone | Title | Focus Area | Status | Key Verified Evidence |
|---|---|---|---|---|
| **Milestone 10** | Data Integrity & Mock-Data Audit | Relational metric tracing, deduplication, cold restart | **Verified Complete** | Dynamic summary API, `GET /api/v1/sources/runs/all`, 5 automated tests in `tests/test_data_integrity.py`. |
| **Milestone 11** | Local Real-Time Monitoring | Windows Event Log collector, live host detection | **Verified Complete** | Live collection across channels on `OMAWACHAT07`, watermark progression, genuine `-EncodedCommand` alert generation (`tests/test_local_collector.py`). |
| **Milestone 12** | Detection Quality & Reliability | Confusion matrix, boundary tests, malformed inputs | **Verified Complete** | 15 tests in `tests/test_detection_quality_reliability.py`, mathematical precision/recall/F1 (1.0), 32 scenario benchmark 100%. |
| **Milestone 13** | End-to-End SOC Workflow | 9-phase forensic lifecycle, RBAC isolation, cold restart | **Verified Complete** | `tests/test_end_to_end_soc_workflow.py` validating complete lifecycle from ingestion to Markdown/JSON reporting and playbook simulation. |
| **Milestone 14** | Final Security & Local Release Readiness | Hardening, unified launcher, in-app admin auth, UAC separation | **Verified Complete** | `start_traceproof.py`, `run_local.bat`, in-app admin challenge in `Header.tsx`, 228 total tests passing, clean frontend build. |

