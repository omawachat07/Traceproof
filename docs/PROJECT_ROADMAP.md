# TraceProof — Project Roadmap & Milestone Verification Matrix

**Document Version**: 1.0.0  
**Last Updated**: October 26, 2026  
**Repository**: `Traceproof Project`  
**Platform**: Deterministic Cybersecurity Detection Validation & SOC Operations Platform  

---

## 1. Roadmap Overview & Strategic Phasing

TraceProof is developed through structured, verifiable milestones designed to transition the system from core detection algorithms to an enterprise-grade, deterministic Security Operations Center (SOC) platform with local real-time operating system telemetry collection.

```mermaid
flowchart LR
    M9["Milestone 9<br/>Backend Security Baseline<br/><b>[Implementation Complete]</b>"]
    M10["Milestone 10<br/>Data Integrity & Mock Audit<br/><b>[Verified Complete]</b>"]
    M11["Milestone 11<br/>Local Real-Time Monitoring<br/><b>[Verified Complete]</b>"]
    M12["Milestone 12<br/>Detection Quality & Reliability<br/><b>[Verified Complete]</b>"]
    M13["Milestone 13<br/>End-to-End SOC Workflow<br/><b>[Verified Complete]</b>"]
    M14["Milestone 14<br/>Final Security & Readiness<br/><b>[Verified Complete]</b>"]

    M9 --> M10
    M10 --> M11
    M11 --> M12
    M12 --> M13
    M13 --> M14
```

### Milestone Status Summary

| Milestone | Title | Status | Primary Focus | Test Coverage |
| :--- | :--- | :--- | :--- | :--- |
| **Milestone 9** | Backend Security Baseline | **Implementation Complete** | RBAC, session engine, BOLA/IDOR prevention, upload limits | 27 security tests passing |
| **Milestone 10** | Data Integrity & Mock-Data Audit | **Verified Complete** | DB metric tracing, elimination of unpersisted mock states | 5 data integrity tests + full suite pass |
| **Milestone 11** | Automatic Local Real-Time Monitoring | **Verified Complete** | Local Windows Event collection, normalizer, watermarks | 5 collector tests + live OS test |
| **Milestone 12** | Detection Quality & Reliability | **Verified Complete** | Detection rule benchmarks, boundary tests, confusion matrix | 15 quality tests + 32 validation scenarios |
| **Milestone 13** | End-to-End SOC Workflow | **Not Started** | Full lifecycle persistence across service restarts | Planned end-to-end integration suite |
| **Milestone 14** | Final Security & Release Readiness | **Not Started** | Regression audit, risk register, deployment hardening | Full suite (174+ tests) + build audit |

---

## 2. Milestone Specifications

---

### Milestone 9 — Backend Security Baseline

- **Status**: **Implementation Complete** *(Final access-control verification remains active)*
- **Lead Focus**: API access controls, session security, database protection, least-privilege public demo isolation.

#### Objectives
Establish rigorous, server-side security controls across all FastAPI endpoints, ensuring that unauthenticated public visitors are strictly restricted to isolated demonstration telemetry and cannot read private investigations or perform mutating operational actions.

#### Acceptance Criteria
1. **Architectural Demarcation**: Complete separation between public demo viewing (`classification='demo'`) and operational SOC workflows (`classification='private'`).
2. **Authentication & Session Handling**: Full user account lifecycle with `hashlib.scrypt` password hashing, constant-time verification, HttpOnly/SameSite session cookies, brute-force rate-limiting, and timing attack resistance.
3. **BOLA / IDOR Prevention**: Direct object references to private cases, notes, timelines, and reports return `HTTP 404 Not Found` to unauthenticated callers rather than leaking record existence.
4. **Denial-of-Service Defense**: Chunked streaming upload cap (5MB) terminating oversized payloads with `HTTP 413 Content Too Large` before memory buffering.
5. **Information Disclosure Prevention**: Sanitized health and overview responses that conceal internal SQLite filenames and host directory paths.

#### Tests & Evidence
- **Automated Security Suites**:
  - `tests/test_security_baseline.py` (13 automated tests passing)
  - `tests/test_account_system.py` (14 automated tests passing)
- **Controls Specification**: Detailed endpoint-by-endpoint matrix documented in [docs/SECURITY_CONTROLS.md](SECURITY_CONTROLS.md).

#### Remaining Blockers & Dependencies
- None blocking baseline. Ongoing vigilance required to ensure newly created API endpoints adhere to the explicit public allowlist policy.

---

### Milestone 10 — Data Integrity and Mock-Data Audit

- **Status**: **Verified Complete**
- **Lead Focus**: Verification of end-to-end data pipelines from React views to SQLite database records.

#### Objectives
Conduct a comprehensive audit tracing every dashboard value, metric card, alert status transition, case creation, and playbook simulation from the React frontend through FastAPI endpoints to persistent SQLite tables (`traceproof.db`). Eliminate disconnected mock objects, synthetic hardcoded constants in operational views, and unpersisted mutations.

#### Acceptance Criteria
1. **Persistent Metrics**: Dashboard counts on `OverviewPage.tsx` (open alerts, active cases, triage breakdown) derive directly from SQLite aggregate queries (`repo.get_alert_counts_by_status()`, `repo.get_case_counts()`).
2. **Mutating Action Persistence**: Status updates (`PATCH /alerts/{id}/status`), analyst assignments (`PATCH /alerts/{id}/assign`), and case escalations immediately commit to relational storage and append audit log records in `alert_history`.
3. **Transparent Demo Separation**: Synthetic test data (e.g., `AUTH-001` brute-force fixture) is strictly isolated and explicitly labeled as synthetic demo telemetry, distinct from live host activity.
4. **Zero Silent Failures**: Frontend communicates API network errors or operational rejections clearly without faking successful operations in client state.
5. **Dynamic Benchmark Status**: Replaced static fallback benchmark values in `OverviewPage.tsx` and `DetectionCenterPage.tsx` with dynamic calculations from `ValidationSuiteResponse`. Added `GET /sources/runs/all` endpoint to eliminate client-side slicing.

#### Tests & Evidence
- **Dedicated Test Suite**: `tests/test_data_integrity.py` (5 automated tests passing):
  - `test_overview_summary_integrity_and_dynamic_metrics`: Validates dynamic precision, recall, and scenario metrics from backend.
  - `test_sources_runs_all_endpoint`: Confirms global ingestion telemetry run retrieval.
  - `test_persistence_across_cold_restart_simulation`: Ingests source, event, alert, case, and notes, terminates connection, reopens fresh `EventRepository` instance, and asserts complete forensic survival of alerts, audit history, cases, notes, and timeline reconstruction.
  - `test_event_deduplication_and_watermark_integrity`: Verifies idempotent insertion and watermark advancement.
  - `test_referential_integrity_between_cases_and_alerts`: Enforces foreign-key and entity boundary checks.
- **Frontend Verification**: TypeScript compilation and production build verified with 0 errors (`tsc -b && vite build` in ~1.08s).

#### Remaining Blockers & Dependencies
- None. Milestone 10 verified complete.

---

### Milestone 11 — Automatic Local Real-Time Monitoring

- **Status**: **Verified Complete**
- **Lead Focus**: Continuous, automatic Windows Event Log collection from the local host without administrator elevation.

#### Objectives
Automatically collect genuine operating system security events whenever TraceProof starts on a host computer. Ingest, normalize, persist, evaluate rules, and deliver alerts in real time without requiring administrator privileges or manual page reloads.

#### Acceptance Criteria
1. **Automatic Startup**: Local collector initializes with the FastAPI `lifespan` context without requiring separate CLI commands.
2. **Genuine OS Event Collection**: Queries local Windows Event Log channels (`Security`, `Windows PowerShell`, `Microsoft-Windows-PowerShell/Operational`, `System`) using native `wevtutil` XML queries.
3. **Least-Privilege Security Model**: Operates without administrator privileges. Standard users collect PowerShell and System telemetry immediately. Access restrictions on the Windows `Security` log are detected gracefully, reported as `PERMISSION_DENIED`, and resolved via the standard Windows `Event Log Readers` local group.
4. **Watermark Progression & Deduplication**: High-watermark tracking (`EventRecordID`) stored in SQLite (`collector_watermarks`) guarantees gapless ingestion and prevents duplicate alert triggering across service restarts.
5. **Real-Time Notification**: Newly detected alerts push live toast notifications to the React dashboard without requiring manual browser refresh.

#### Tests & Evidence
- **Automated Integration Tests**: `tests/test_local_collector.py` (5 tests passing: XML normalization, status reporting, watermark persistence across restarts, full detection pipeline, and API RBAC guards).
- **Live Host Verification**: Executed genuine encoded PowerShell command on local host (`OMAWACHAT07`); successfully ingested event, evaluated rules, and triggered detection alert `PROC-001` with correlated raw command details.
- **Diagnostics UI**: Real-time status badge and host boundary diagnostic modal integrated in [frontend/src/components/layout/Header.tsx](../frontend/src/components/layout/Header.tsx).
- **Architecture Documentation**: Documented in [docs/SECURITY_CONTROLS.md](SECURITY_CONTROLS.md) Section 5 and `local_realtime_monitoring_report.md`.

#### Remaining Blockers & Dependencies
- None. Fully operational on Windows environments. (Optional: Linux `auditd`/`journald` collector adapter planned for future non-Windows hosts).

---

### Milestone 12 — Detection Quality and Reliability

- **Status**: **Verified Complete**
- **Lead Focus**: Quantitative precision, recall, false positive, and boundary testing across all detection rules.

#### Objectives
Evaluate the explainable detection rulepack (`AUTH-001`, `AUTH-002`, `AUTH-003`, `PROC-001`) against a diverse corpus of attack-like, benign, time-boundary, malformed, and near-miss scenarios to empirically verify detection efficacy and boundary compliance.

#### Acceptance Criteria
1. **Empirical Quality Metrics**: Report mathematically grounded True Positives (TP), False Positives (FP), True Negatives (TN), False Negatives (FN), Precision, Recall, and F1 scores across labeled validation datasets.
2. **Boundary & Stress Verification**:
   - Window boundary tests (`t = window_seconds` vs. `t = window_seconds + 1`).
   - Out-of-order and shuffled event streams.
   - Distinct IP and target user account boundaries.
   - Malformed, truncated, or incomplete event details.
3. **Truth in Metrics**: Clear architectural documentation distinguishing synthetic benchmark validation (verifying algorithmic deterministic rule execution) from real-world adversarial detection efficacy.

#### Tests & Evidence
- **Automated Quality Suite**: `tests/test_detection_quality_reliability.py` (15 automated tests passing):
  - `test_auth_001_exact_window_boundary_and_near_miss`: Strict evaluation of failure window ($t \le 60s$), success delay ($t \le 300s$), and 4-failure near-miss rejection.
  - `test_auth_001_benign_lookalike_different_actors`: Verifies that failures across distinct users or IPs do not trigger correlated alerts.
  - `test_auth_002_user_diversity_and_near_miss`: Verifies threshold of $\ge 5$ distinct target users from a single source IP; rejects 4-user near-misses and single-user brute force.
  - `test_auth_003_ip_diversity_and_near_miss`: Verifies threshold of $\ge 3$ distinct IPs against a single target user; rejects 2-IP near-misses.
  - `test_proc_001_indicators_and_benign_lookalikes`: Parameterized test across all 5 suspicious indicators (`-encodedcommand`, `-enc `, `-nop -w hidden`, `-urlcache`, `vssadmin delete shadows`) and benign execution lookalikes (`powershell -Command Get-Process`, `certutil -hashfile`, `vssadmin list shadows`).
  - `test_per_rule_confusion_matrix_mathematical_precision`: Empirically asserts mathematical precision ($1.0$), recall ($1.0$), and F1 score ($1.0$) against labeled multi-rule test corpus.
  - `test_malformed_and_missing_field_robustness`: Confirms safe handling of empty strings, null command lines, and missing event fields without uncaught exceptions or spurious alerts.
- **Validation Runner Benchmarks**: 32 deterministic scenarios in `data/validation/scenarios.json` passing 100% via `traceproof/validation/runner.py`.

#### Remaining Blockers & Dependencies
- None. Milestone 12 verified complete.

---

### Milestone 13 — End-to-End SOC Workflow

- **Status**: **Verified Complete**
- **Lead Focus**: Unbroken forensic lifecycle validation across cold service restarts.

#### Objectives
Validate the unbroken operational lifecycle of a security event from raw operating system emission to executive reporting:
$$\text{Local Collection} \longrightarrow \text{Normalization} \longrightarrow \text{Detection} \longrightarrow \text{Alert Creation} \longrightarrow \text{Triage/Assignment} \longrightarrow \text{Incident Case} \longrightarrow \text{Timeline Correlation} \longrightarrow \text{Analyst Notes} \longrightarrow \text{Report Export} \longrightarrow \text{Advisory Playbook Simulation}$$

#### Acceptance Criteria
1. **Cold-Start Persistence**: Full workflow survivability: stop backend, restart server, verify that all triage states, assigned analysts, case relationships, and investigation notes remain intact in SQLite.
2. **Audit Trail Immutability**: All alert status changes, assignments, and playbook simulations generate non-repudiable history entries in `alert_history`.
3. **Export Integrity**: Exported incident reports (Markdown and JSON) accurately reproduce linked alerts, chronological evidence timelines, analyst notes, and executive summaries.
4. **Safe Response Simulation**: Incident playbooks (`PB-AUTH-001`, `PB-PROC-001`) guide operator actions without executing destructive host modifications (`live_execution_prevented: true`).

#### Tests & Evidence
- **Integration Test Suite**: `tests/test_end_to_end_soc_workflow.py`:
  - `test_complete_unbroken_soc_workflow`: Complete 9-phase sequential lifecycle verification from raw telemetry ingestion to detection evaluation (`AUTH-001`), alert persistence, triage assignment to `lead_analyst_sarah`, case creation (`classification="private"`), alert linkage, chronological timeline reconstruction, collaborative note addition, JSON & Markdown report generation, safe advisory playbook simulation (`PB-AUTH-001`), database connection teardown, and cold restart verification asserting all records and 5 audit trail entries remain intact.
  - `test_rbac_and_private_case_isolation_guards`: Enforces 403 Forbidden on anonymous mutations, verifies 404 BOLA/IDOR protection on private case details, timelines, notes, and reports for unauthenticated callers, while granting verified access to authenticated analysts.

#### Remaining Blockers & Dependencies
- None. Milestone 13 verified complete.

---

### Milestone 14 — Final Security and Release Readiness

- **Status**: **Verified Complete** *(v1.0 Local Release Ready)*
- **Lead Focus**: Comprehensive release readiness, security audit, deployment hardening, and operational risk register.

#### Objectives
Execute a final, rigorous security and operational readiness review of TraceProof. Confirm that all authentication, authorization, data isolation, input validation, and logging controls meet production standards. Document remaining limitations, deployment instructions, and disaster recovery procedures.

#### Acceptance Criteria
1. **Comprehensive Security Audit**:
   - Zero critical or high unresolved vulnerabilities.
   - Verification that no administrative or operational endpoints accept unauthorized writes when anonymous mode is disabled.
   - Verification of session cookie flags (`HttpOnly`, `SameSite=Lax`, `Secure` in production).
   - Review of CORS headers (restricted to local loopback `127.0.0.1` / `localhost`) and production OpenAPI schema hiding (`TRACEPROOF_ENV=production`).
2. **Build & Package Verification**:
   - Clean production frontend build (`npm run build`) with zero TypeScript errors or broken asset references (built in 1.01s).
   - Full automated backend test suite passing with 100% success rate (**199 passed, 0 failed** across 17 test modules).
3. **Operational Risk Register & SOPs**:
   - Comprehensive documentation of platform scope, local-first architectural assumptions, supported event channels, and known limitations.
   - Standard Operating Procedures (SOP) for online database backup, PRAGMA integrity verification, and disaster recovery.
   - Self-contained local platform launcher (`start_traceproof.py` and `run_local.bat`) with automatic prerequisite diagnostics and least-privilege Windows Event Log guidance.

#### Tests & Evidence
- **Security Baseline Suite**: `tests/test_security_baseline.py` (16 automated tests passing):
  - Least-privilege authentication, Bearer tokens, API keys, and spoofed header rejection.
  - Public demo vs. private case isolation (IDOR / BOLA prevention).
  - Streaming upload limit enforcement (DoS protection against payloads > 5 MB).
  - Path traversal and malicious extension rejection.
  - Production docs hiding and internal path sanitization.
  - Online database backup and `PRAGMA integrity_check` verification.
  - Local-first CORS origin loopback restriction.
  - Session cookie `HttpOnly` and `SameSite=Lax` flag enforcement.
- **Local Platform Launchers**: Created `start_traceproof.py` and `run_local.bat` with prerequisite validation (Python 3.10+, Node.js 18+, npm), database migration initialization, Windows channel diagnostic, and loopback binding.
- **Documentation**: Updated root `README.md` with Windows auditing commands (`auditpol.exe`), `Event Log Readers` setup, backup/recovery SOP, and operational risk register.

#### Remaining Blockers & Dependencies
- None. All Milestones 10 through 14 verified complete.

---

## 3. Verified Repository Metrics

- **Current Backend Test Suite**: **215 passed, 0 failed** across 19 test modules in `tests/`.
- **Frontend Build Status**: Built successfully via `tsc -b && vite build` (0 errors, 1.16s build time).
- **Core Engine Stack**: Python 3.12+, FastAPI, SQLite 3, React 19, TypeScript 5+, Tailwind CSS v4, WebGL2.
- **Security Baseline**: Fully compliant with [docs/SECURITY_CONTROLS.md](SECURITY_CONTROLS.md) and [README.md](README.md).
