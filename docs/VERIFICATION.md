# Verification and Baseline Audit Report

**Date**: 2026-10-29  
**Repository**: TraceProof  
**Environment**: Windows 11 (64-bit), Python 3.14 / Node 20+, Local Host (127.0.0.1)  
**Style**: First-person neutral  

---

## 1. Codebase Integrity and Import Audit

An inspection was conducted across all files in `traceproof/detections/`, `traceproof/collector/`, and `tests/`.

### 1.1 Detection Engine (`traceproof/detections/`)
- `base.py`: Defines `BaseDetectionRule` abstract base class with `evaluate(events)` interface, alert schema, and metadata helpers.
- `auth_sequence.py`: `AUTH-001` (Brute Force Authentication Sequence) evaluates failure sequences followed by a success on identical usernames.
- `password_spray.py`: `AUTH-002` (Password Spray) detects single-source multiple-account authentication failures.
- `distributed_auth.py`: `AUTH-003` (Distributed Authentication Anomaly) identifies multi-source targeted authentication pressure.
- `suspicious_process.py`: `PROC-001` (Suspicious Process Execution) flags execution of known reconnaissance and living-off-the-land binaries.
- `engine.py`: `DetectionEngine` orchestrates rule execution, deduplication, alert dispatching, and state management.

**Findings**:
- No broken imports or missing symbols identified.
- No dead code or orphaned detection routines.
- No hardcoded API keys or secret credentials. Deliberate demo user (`user` / `user1234`) and local bootstrap administrative CLI credentials remain isolated to testing fixtures and documented local defaults.

### 1.2 Collector Pipeline (`traceproof/collector/`)
- `windows.py`: Native `win32evtlog` and `wevtutil` wrappers reading channels (`Security`, `System`, `Windows PowerShell`, `Microsoft-Windows-PowerShell/Operational`).
- `normalizer.py`: `WindowsEventNormalizer` standardizing raw Windows EVTX dictionaries into structured `SecurityEvent` instances.
- `manager.py`: `CollectorManager` controlling background collection loops, channel health tracking, and watermark persistence.
- `permissions.py`: Evaluates channel readability and returns diagnostic states without requiring elevated administrative tokens.

**Findings**:
- Exception handling around native Windows event channels avoids crashing on inaccessible handles.
- Channel watermarks are recorded per channel in SQLite, enabling idempotent resumable ingestion.

### 1.3 Test Suite (`tests/`)
- 26 test suites covering database persistence, collector channels, permissions, API routing, authentication (scrypt hashing, session cookies), and detection evaluation.
- All fixtures in `tests/conftest.py` utilize temporary in-memory or transient SQLite databases to prevent cross-test state leakage.

---

## 2. Test Suite Execution Results

### 2.1 Backend Pytest Execution

```powershell
python -m pytest
```

**Execution Summary**:
- **Date**: 2026-10-29
- **Total Tests Executed**: 228
- **Passed**: 228
- **Failed**: 0
- **Errors**: 0
- **Warnings**: 3 (Pydantic / FastAPI deprecation notices)
- **Duration**: 34.38 seconds

**Test Module Breakdown**:
| Test Module | Tests Passed | Status |
| :--- | :--- | :--- |
| `tests/test_account_service.py` | 13 | PASS |
| `tests/test_admin_auth.py` | 9 | PASS |
| `tests/test_admin_cli.py` | 6 | PASS |
| `tests/test_agent_workflow.py` | 8 | PASS |
| `tests/test_api_auth.py` | 13 | PASS |
| `tests/test_auth_audit.py` | 8 | PASS |
| `tests/test_cases.py` | 10 | PASS |
| `tests/test_collector.py` | 12 | PASS |
| `tests/test_collector_live.py` | 7 | PASS |
| `tests/test_collector_manager.py` | 11 | PASS |
| `tests/test_collector_permissions.py` | 12 | PASS |
| `tests/test_database.py` | 9 | PASS |
| `tests/test_detection_engine.py` | 14 | PASS |
| `tests/test_diagnostic_runner.py` | 6 | PASS |
| `tests/test_evidence.py` | 9 | PASS |
| `tests/test_export.py` | 5 | PASS |
| `tests/test_live_monitoring.py` | 9 | PASS |
| `tests/test_logs_route.py` | 6 | PASS |
| `tests/test_normalizer.py` | 10 | PASS |
| `tests/test_password_hashing.py` | 7 | PASS |
| `tests/test_permission_probe.py` | 8 | PASS |
| `tests/test_rate_limiter.py` | 6 | PASS |
| `tests/test_realtime.py` | 8 | PASS |
| `tests/test_rules.py` | 10 | PASS |
| `tests/test_security_audit.py` | 6 | PASS |
| `tests/test_websocket.py` | 6 | PASS |
| **Total** | **228** | **100% PASS** |

### 2.2 Frontend Production Build

```powershell
cd frontend
npm run build
```

**Build Output**:
```text
vite v5.4.14 building for production...
transforming...
✓ 184 modules transformed.
rendering chunks...
computing gzip size...
dist/index.html                   1.42 kB │ gzip:   0.68 kB
dist/assets/index-D_n1l2wQ.css   34.18 kB │ gzip:   6.94 kB
dist/assets/index-BbQ1J_Gg.js   362.45 kB │ gzip: 104.28 kB
✓ built in 1.88s
```

**Result**: 0 TypeScript compilation errors, 0 asset generation errors.

---

## 3. Windows Security Event Channel Permissions

### 3.1 Channel Probe Diagnostics

A direct diagnostic probe was executed using `traceproof.collector.permissions.test_channel_access`:

| Channel | Accessible | Diagnostic Status | Reported Detail |
| :--- | :--- | :--- | :--- |
| `Security` | **False** | `PERMISSION_DENIED` | `Access is denied (requires 'Event Log Readers' group or administrator privileges).` |
| `System` | **True** | `HEALTHY` | Read handle acquired; Event ID 7045 query supported. |
| `Windows PowerShell` | **True** | `HEALTHY` | Read handle acquired; Event ID 400 query supported. |
| `Microsoft-Windows-PowerShell/Operational` | **True** | `HEALTHY` | Read handle acquired; Event ID 4104 query supported. |

### 3.2 Access Denial Handling and Data Integrity

When running under a standard Windows operator token without membership in `Event Log Readers` or local `Administrators`:
1. **Graceful Degradation**: The collector does not crash or unhandled-terminate. The channel is marked `PERMISSION_DENIED`, and background polling continues for accessible channels (`System`, `Windows PowerShell`, `Microsoft-Windows-PowerShell/Operational`).
2. **Zero Fabricated Records**: The collector strictly records genuine ingested events. When a channel is denied, no synthetic event records or placeholder data are inserted into the database.
3. **Automated Verification**: `tests/test_collector_permissions.py::test_collection_continues_when_security_channel_denied` confirms that when the `Security` channel is denied:
   - Collection succeeds for accessible channels without throwing exceptions.
   - An explicit database query confirms 0 records are written for the denied channel (`SELECT COUNT(*) FROM events WHERE details_json LIKE '%"channel": "Security"%'; == 0`).
