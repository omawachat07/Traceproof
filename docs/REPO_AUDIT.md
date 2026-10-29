# TraceProof — Repository Audit & Architectural Map

**Document Version:** 1.0.0  
**Audit Date:** 2026-10-29  
**Repository:** `Traceproof Project`  
**Execution Environment:** Windows 11 (AMD64), Python 3.14.8, Node.js v22.14.0  

---

## 1. Repository Structure & Component File Mapping

The repository consists of a decoupled Python backend with detection and telemetry ingestion engines, a SQLite relational store with Write-Ahead Logging (WAL), an automated Windows Event Log collector, and a React + TypeScript single-page web console.

### 1.1 Detection Rule Definitions
All detection rules inherit from the abstract interface `BaseDetectionRule` and reside in `traceproof/detections/`:
- `traceproof/detections/base.py`: Abstract base class `BaseDetectionRule` defining standardized rule metadata, required schema fields, thresholds, and the `evaluate()` contract.
- `traceproof/detections/auth_sequence.py`: Rule `AUTH-001` (Suspicious Authentication Sequence — MITRE ATT&CK T1110.001).
- `traceproof/detections/password_spray.py`: Rule `AUTH-002` (Password Spraying Indicator — MITRE ATT&CK T1110.003).
- `traceproof/detections/distributed_auth.py`: Rule `AUTH-003` (Distributed Authentication Attempts — MITRE ATT&CK T1110.001 / T1110.003).
- `traceproof/detections/suspicious_process.py`: Rule `PROC-001` (Suspicious Command-Line Indicator — MITRE ATT&CK T1059.001).

### 1.2 Detection Engine Entry Points
The detection engine is orchestrated through `traceproof/detections/engine.py` (`DetectionEngine`) and invoked across multiple ingestion pathways:
- `traceproof/detections/engine.py`: Core detection engine instance managing registered rule sets, batch evaluation, and alert generation.
- `traceproof/storage/repository.py`: Relational data repository (`EventRepository.ingest_event`, `EventRepository.ingest_events`) linking event persistence with detection evaluation.
- `traceproof/collector/manager.py`: Host telemetry collector loop passing normalized Windows events to storage and detection.
- `traceproof/api/routes/sources.py`: REST API telemetry ingestion endpoints (`POST /api/v1/sources/{source_id}/ingest`, presets, and file uploads).
- `traceproof/cli.py`: Command-line interface entry points for detection (`traceproof detect`) and validation benchmarking (`traceproof validate`).
- `traceproof/validation/runner.py`: Synthetic scenario runner evaluating ground truth against detection engine outputs.

### 1.3 Windows Event Collector Code
The telemetry collection subsystem queries Windows event channels via `wevtutil` and normalizes XML to standard schemas:
- `traceproof/collector/windows.py`: `WindowsEventCollector` class implementing channel probing, watermarking, and `wevtutil` batch collection.
- `traceproof/collector/manager.py`: `CollectorManager` background loop with thread-safe polling and configurable interval timers.
- `traceproof/collector/normalizer.py`: `parse_event_xml_element` parsing XML events into `SecurityEvent` schemas for Event IDs 4624, 4625, 4688, 400, 4104, 5156, and 7045.
- `traceproof/collector/permissions.py`: Operating mode validation (`public_demo` vs `local_monitoring`), diagnostic probing, and token-gated UAC elevation helpers.

### 1.4 Authentication & Identity Module
User authentication, password hashing, and session management reside in `traceproof/auth/`:
- `traceproof/auth/passwords.py`: Cryptographic password hashing and verification utilities.
- `traceproof/auth/service.py`: `AuthService` handling registration, authentication, session tokens, rate limiting, and administrator bootstrap/rotation.
- `traceproof/auth/models.py`: Account entity dataclasses, role definitions (`admin`, `analyst`, `public`), and exceptions.
- `traceproof/api/routes/auth.py`: REST API endpoints for login, logout, registration, profile inspection, and password rotation.

### 1.5 Existing Tests
Automated tests reside in `tests/` and execute via `pytest`:
- `tests/test_account_system.py`: Account registration, role boundary enforcement, rate limiting, session cookies.
- `tests/test_api.py`: FastAPI endpoints, health checks, alert lifecycle, and case management.
- `tests/test_auth_sequence.py`: Detection unit tests for rule `AUTH-001`.
- `tests/test_case_management.py`: Case creation, status updates, alert linking, and persistence.
- `tests/test_cli_workflow.py`: End-to-end CLI command workflows.
- `tests/test_collector_permissions.py`: Operating mode enforcement, administrator token challenge, and UAC elevation handling.
- `tests/test_data_integrity.py`: Dynamic metric tracing, deduplication, and cold restart verification.
- `tests/test_detection_quality_reliability.py`: Boundary conditions, confusion matrix math, and malformed inputs.
- `tests/test_distributed_auth.py`: Detection unit tests for rule `AUTH-003`.
- `tests/test_end_to_end_soc_workflow.py`: Full forensic lifecycle across alerts, cases, timelines, notes, and playbooks.
- `tests/test_engine_integration.py`: Detection engine execution against SQLite repository.
- `tests/test_event_parser.py`: Timestamp parsing, ISO-8601 normalization, and invalid event handling.
- `tests/test_local_collector.py`: Windows event channel probing, XML parsing, and collector watermarks.
- `tests/test_models.py`: SecurityEvent, Alert, and Case dataclass serialization.
- `tests/test_notes.py`: Case analyst note persistence and attribution.
- `tests/test_password_spray.py`: Detection unit tests for rule `AUTH-002`.
- `tests/test_public_demo_regression.py`: Read-only public demo mode guardrails on clean database.
- `tests/test_reporting.py`: Markdown and JSON incident report generation.
- `tests/test_rule_pack_integration.py`: Rule pack evaluation against mixed event batches.
- `tests/test_security_audit.py`: Salted hash verification, CORS headers, and credential exposure prevention.
- `tests/test_security_baseline.py`: Role-based access control, file upload size limits, and session cookie flags.
- `tests/test_soc_operations.py`: Alert triage state transitions, prioritization scoring, and playbook simulation.
- `tests/test_storage.py`: SQLite initialization, idempotent event storage, and filtered queries.
- `tests/test_suspicious_process.py`: Detection unit tests for rule `PROC-001`.
- `tests/test_timeline.py`: Multi-alert event chronological sorting and tie-breaking.
- `tests/test_validation_runner.py`: Synthetic validation corpus execution and confusion matrix calculation.

### 1.6 Frontend Build Configuration
The user interface is structured as a single-page application inside `frontend/`:
- `frontend/package.json`: Dependencies (React 19, Lucide React, Tailwind CSS v4, Motion).
- `frontend/vite.config.ts`: Vite bundler configuration with API reverse proxy to `127.0.0.1:8000`.
- `frontend/tsconfig.json`: TypeScript configuration root referencing project configurations.
- `frontend/tsconfig.app.json`: Strict TypeScript compiler options for frontend application code.
- `frontend/tsconfig.node.json`: TypeScript compiler options for Vite configuration scripts.

### 1.7 Documentation & Specifications
- `README.md`: Primary project documentation covering overview, architecture, setup, and limitations.
- `frontend/README.md`: Frontend development and styling guidelines.
- `docs/PROJECT_ROADMAP.md`: Phased roadmap and milestone verification matrix.
- `docs/SECURITY_CONTROLS.md`: Security controls, RBAC matrix, and least-privilege boundary specification.
- `docs/TESTING_AND_STABILIZATION_REPORT.md`: Pre-release verification and stabilization report.

---

## 2. Password Hashing Verification (Step 1a)

Inspection of `traceproof/auth/passwords.py` confirms that the project uses the standard library `hashlib.scrypt` key derivation function with parameters satisfying NIST SP 800-63B and OWASP guidelines:

| Parameter | Value in Code | Description / Work Factor |
| :--- | :--- | :--- |
| **Algorithm** | `scrypt` (`hashlib.scrypt`) | Memory-hard password-based key derivation function |
| **CPU/Memory Cost ($N$)** | `16384` ($2^{14}$) | Iteration cost factor requiring dedicated memory blocks |
| **Block Size ($r$)** | `8` | Sequential read memory size multiplier |
| **Parallelization ($p$)** | `1` | Concurrent threads parameter |
| **Salt Length** | `16` bytes (`SALT_BYTES = 16`) | Generated via cryptographically secure `secrets.token_bytes(16)` |
| **Derived Key Length ($dklen$)** | `64` bytes (`KEY_BYTES = 64`) | 512-bit derived output hash |
| **Serialization Format** | `scrypt${n}${r}${p}${salt_hex}${hash_hex}` | Self-describing storage format |
| **Verification Method** | `hmac.compare_digest` | Constant-time comparison mitigating timing side-channels |

Plaintext passwords are never stored in SQLite or application logs.
