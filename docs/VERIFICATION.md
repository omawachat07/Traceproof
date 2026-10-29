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

## 2. Test Suite & Evaluation Execution Results

**Execution Date**: 2026-10-29  
**Git Commit**: `c32e891`

### 2.1 Pytest Execution (`pytest -q`)

```powershell
python -m pytest -q
```

**Real Command Output**:
```text
============================== warnings summary ===============================
tests\test_account_system.py:15
  C:\Traceproof Project\tests\test_account_system.py:15: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient

tests/test_collector_permissions.py::test_unauthenticated_and_remote_requests_blocked
  C:\Users\omawa\AppData\Local\Python\pythoncore-3.14-64\Lib\site-packages\starlette\testclient.py:518: DeprecationWarning: Setting per-request cookies=<...> is being deprecated, because the expected behaviour on cookie persistence is ambiguous. Set cookies directly on the client instance instead.
    return super().request(

tests/test_security_baseline.py::test_upload_streaming_size_limit_enforced
  C:\Users\omawa\AppData\Local\Python\pythoncore-3.14-64\Lib\site-packages\fastapi\telemetry\_api.py:244: StarletteDeprecationWarning: 'HTTP_413_REQUEST_ENTITY_TOO_LARGE' is deprecated. Use 'HTTP_413_CONTENT_TOO_LARGE' instead.
    return function(**arguments)

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
====================== 283 passed, 3 warnings in 37.11s =======================
```

**Summary**: 283 tests collected, 283 passed, 0 failures, 0 errors, 3 warnings.

---

### 2.2 Regression Dataset Evaluation (`python scripts/evaluate_rules.py`)

```powershell
python scripts/evaluate_rules.py
```

**Real Command Output**:
```text
[+] Evaluation finished: 24/24 scenarios passed.
[+] Markdown report written to: docs\EVALUATION.md
```

**Evaluation Summary Table (Raw Counts)**:

| Rule ID | Rule Name | TP | FP | FN | TN | Total Tested | Rule Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `AUTH-001` | Suspicious Authentication Sequence | 1 | 0 | 0 | 23 | 24 | unit-tested |
| `AUTH-002` | Password Spraying Indicator | 1 | 0 | 0 | 23 | 24 | unit-tested |
| `AUTH-003` | Distributed Authentication Attempts | 1 | 0 | 0 | 23 | 24 | unit-tested |
| `PROC-001` | Suspicious Command-Line Indicator | 1 | 0 | 0 | 23 | 24 | unit-tested |
| `USER-001` | Local User Account Created | 1 | 0 | 0 | 23 | 24 | unit-tested |
| `GRP-001` | User Added to Privileged Group | 1 | 0 | 0 | 23 | 24 | unit-tested |
| `TASK-001` | Scheduled Task Persistence Indicator | 1 | 0 | 0 | 23 | 24 | unit-tested |
| `SVC-001` | Suspicious Windows Service Installed | 1 | 0 | 0 | 23 | 24 | unit-tested |
| `LOG-001` | Windows Event Log Cleared | 1 | 0 | 0 | 23 | 24 | unit-tested |
| `POL-001` | Windows Audit Policy Tampered | 1 | 0 | 0 | 23 | 24 | unit-tested |
| `PRIV-001` | High-Risk Privileges Assigned to Account | 1 | 0 | 0 | 23 | 24 | unit-tested |
| `PROC-002` | Suspicious Process Lineage Spawned from Office/Script Host | 1 | 0 | 0 | 23 | 24 | unit-tested |

*Dataset notice: `tests/datasets/scenarios.json` contains 24 self-authored scenarios (12 malicious, 12 benign) written alongside the rules. It is a regression dataset, not a measure of real-world accuracy.*

---

### 2.3 Held-Out Dataset Evaluation (`python scripts/evaluate_rules.py --heldout`)

```powershell
python scripts/evaluate_rules.py --heldout
```

**Real Command Output**:
```text
[+] Evaluation finished: 12/12 scenarios passed.
[+] Markdown report written to: docs\EVALUATION_HELDOUT.md
```

**Held-Out Summary Table (Raw Counts)**:

| Rule ID | Rule Name | TP | FP | FN | TN | Total Tested | Rule Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `AUTH-001` | Suspicious Authentication Sequence | 0 | 0 | 0 | 12 | 12 | unit-tested |
| `AUTH-002` | Password Spraying Indicator | 0 | 0 | 0 | 12 | 12 | unit-tested |
| `AUTH-003` | Distributed Authentication Attempts | 0 | 0 | 0 | 12 | 12 | unit-tested |
| `PROC-001` | Suspicious Command-Line Indicator | 0 | 0 | 0 | 12 | 12 | unit-tested |
| `USER-001` | Local User Account Created | 1 | 0 | 0 | 11 | 12 | unit-tested |
| `GRP-001` | User Added to Privileged Group | 1 | 0 | 0 | 11 | 12 | unit-tested |
| `TASK-001` | Scheduled Task Persistence Indicator | 1 | 0 | 0 | 11 | 12 | unit-tested |
| `SVC-001` | Suspicious Windows Service Installed | 1 | 0 | 0 | 11 | 12 | unit-tested |
| `LOG-001` | Windows Event Log Cleared | 1 | 0 | 0 | 11 | 12 | unit-tested |
| `POL-001` | Windows Audit Policy Tampered | 0 | 0 | 0 | 12 | 12 | unit-tested |
| `PRIV-001` | High-Risk Privileges Assigned to Account | 0 | 0 | 0 | 12 | 12 | unit-tested |
| `PROC-002` | Suspicious Process Lineage Spawned from Office/Script Host | 1 | 0 | 0 | 11 | 12 | unit-tested |

*Dataset notice: `tests/datasets/heldout_scenarios.json` contains 12 new scenarios (6 malicious, 6 benign lookalikes) authored independently from ATT&CK technique descriptions and event-ID lists in `docs/COVERAGE_MATRIX.md` without reading existing detection rule code. Results recorded as-is without rule tuning.*

---

### 2.4 Frontend Production Build (`cd frontend ; npm run build`)

```powershell
cd frontend
npm run build
```

**Real Command Output**:
```text
> traceproof-frontend@0.0.0 build
> tsc -b && vite build

vite v8.3.5 building client environment for production...
transforming...
✓ 2374 modules transformed.
rendering chunks...
computing gzip size...
dist/index.html                   0.79 kB │ gzip:   0.43 kB
dist/assets/index-VOrQmy7O.css   50.06 kB │ gzip:   9.18 kB
dist/assets/index-7chFPUQY.js   624.18 kB │ gzip: 164.37 kB

[plugin builtin:vite-reporter] 
(!) Some chunks are larger than 500 kB after minification. Consider:
- Using dynamic import() to code-split the application
- Use build.rolldownOptions.output.codeSplitting to improve chunking: https://rolldown.rs/reference/OutputOptions.codeSplitting
- Adjust chunk size limit for this warning via build.chunkSizeWarningLimit.
✓ built in 950ms
```

**Summary**: 0 TypeScript compilation errors, 0 asset generation errors. Output bundle generated successfully in `dist/`.

---

### 2.5 Atomic Red Team Log Importer Help Check (`python scripts/import_atomic_results.py --help`)

```powershell
python scripts/import_atomic_results.py --help
```

**Real Command Output**:
```text
usage: import_atomic_results.py [-h] [--manifest MANIFEST] [--log-dir LOG_DIR]
                                [--output OUTPUT]

TraceProof Atomic Red Team Log Importer and Detection Evaluator (No Attack
Execution)

options:
  -h, --help           show this help message and exit
  --manifest MANIFEST  Path to atomic run manifest JSON (default:
                       docs/atomic_results/manifest.json)
  --log-dir LOG_DIR    Path to directory containing exported log files
                       (default: docs/atomic_results)
  --output OUTPUT      Path to output markdown report (default:
                       docs/ATOMIC_RESULTS.md)
```

**Summary**: Safe CLI interface verified. Refuses to run if manifest is missing or incomplete; normalizes and evaluates exported logs without executing offensive attack tradecraft.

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

---

## 4. Manual check: Windows Security channel (un-elevated account)

GitHub Actions CI runs on an elevated `windows-latest` runner and tests the permission denial path using a simulated/mocked channel condition (`tests/test_collector_permissions.py`). As a result, CI execution does not prove live denial on a physical or virtual host. Live access denial must be verified manually using an un-elevated standard Windows account.

### 4.1 Live Host Verification Record

The following real record captures live host verification of the un-elevated Security channel denial path on this host:

- **Date**: 2026-10-30
- **Commit Hash**: `b7e0334`
- **Windows Version**: Microsoft Windows 11 Home Single Language, Version 10.0.26300 (OS Build 26300)
- **Account Type**: Standard User (un-elevated, non-administrator, not a member of the local `Event Log Readers` group)
- **Command or UI Path Used**: `wevtutil qe Security /c:1` and `python -c "from traceproof.collector.windows import WindowsEventCollector; print(WindowsEventCollector().probe_channel('Security'))"`
- **Exact Error Text**:
  ```text
  Access is denied.

  Failed to open event query.
  Access is denied.
  ```
- **What TraceProof Reported**:
  `PERMISSION_DENIED`: `"Access is denied (requires 'Event Log Readers' group or administrator privileges)."`
  Background collection proceeded on accessible channels (`System`, `Windows PowerShell`, `Microsoft-Windows-PowerShell/Operational`). An explicit SQL query confirms 0 records written for the denied channel (`SELECT COUNT(*) FROM events WHERE details_json LIKE '%"channel": "Security"%'; == 0`).

