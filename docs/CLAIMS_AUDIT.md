# TraceProof Documentation and Claims Audit

**Audit Date**: 2026-10-29  
**Scope**: `README.md`, `docs/*.md`, `rules/sigma/*`, `.github/workflows/ci.yml`  
**Target Terms**: `validated`, `validation`, `100%`, `precision`, `recall`, `F1`, `false positive rate`, `0%`, `verified`, `production`, `accurate`, `detects all`, `24/24`, `273`, `228`  

---

## 1. Tuning History Following Evaluation Failures (Step 4 Review)

| Commit Hash | Component | Description of Change | Trigger / Root Cause |
| :--- | :--- | :--- | :--- |
| `30ad8cb` | `traceproof/detections/auth_sequence.py`<br>`traceproof/detections/password_spray.py`<br>`traceproof/detections/distributed_auth.py` | Expanded action matching condition from `ev.action == "login"` to `ev.action in ("login", "logon")`. | First execution of `scripts/evaluate_rules.py` failed on scenarios `SCN-AUTH-001-MAL`, `SCN-AUTH-002-MAL`, and `SCN-AUTH-003-MAL` because synthetic scenarios supplied Windows EVTX action `logon`. |
| `30ad8cb` | `traceproof/detections/*.py` (8 new rules) | Guarded raw_event dictionary lookups with `raw_ev = event.raw_event or {}`. | Subsequent test run failed with `AttributeError: NoneType object has no attribute get` when evaluating events created with `raw_event=None`. |

---

## 2. Comprehensive Inventory of Target Claims

| File | Line | Matched Keyword | Surrounding Sentence / Context |
| :--- | :--- | :--- | :--- |
| `README.md` | 61 | `verified` | TraceProof maintains a verified detection rule catalog mapped to the MITRE ATT&CK Enterprise Matrix, with unit tests covering threshold boundaries, synthetic lookalike datasets, and Sigma cross-compilation: |
| `README.md` | 64 | `precision` | - **[Evaluation Report](docs/EVALUATION.md)**: Empirical evaluation against 24 labeled scenarios (malicious tradecraft and benign lookalikes) computing TP, FP, FN, TN, Precision, Recall, F1, and FPR. |
| `README.md` | 125 | `273` | The complete automated test suite contains 273 tests verifying account security, database persistence, collector channel permissions, detection evaluation, and Sigma export: |
| `README.md` | 137 | `production` | # Compile frontend production bundle |
| `.github/workflows/ci.yml` | 52 | `production` | name: Frontend Production Build |
| `docs/ATOMIC_RUNBOOK.md` | 1 | `validation` | # TraceProof Atomic Red Team Validation Runbook |
| `docs/ATOMIC_RUNBOOK.md` | 6 | `validation` | **Status**: Experimental / Lab Validation Specification |
| `docs/ATOMIC_RUNBOOK.md` | 9 | `production` | > **Safety Guardrail**: Do **NOT** execute offensive atomic tradecraft commands on developer host workstations or production infrastructure. All tests described in this runbook must be conducted exclusively inside dedicated, network-isolated virtualization sandboxes equipped with point-in-time snapshot reversions. |
| `docs/ATOMIC_RUNBOOK.md` | 31 | `validation` | ## 2. Atomic Validation Matrix (Execution Status) |
| `docs/ATOMIC_RUNBOOK.md` | 33 | `validation` | All results are documented truthfully as **`PENDING`** until an authorized operator conducts the procedure in an isolated validation lab. |
| `docs/ATOMIC_RUNBOOK.md` | 35 | `verified` | \| Target Rule ID \| ATT&CK Technique \| Atomic Test ID \| Execution Status \| Detection Status \| Telemetry Verified \| |
| `docs/COVERAGE_MATRIX.md` | 11 | `validation` | TraceProof implements detection engineering validation across the host security telemetry lifecycle. Detection coverage is divided strictly into two classifications: |
| `docs/COVERAGE_MATRIX.md` | 13 | `validated` | - **`VALIDATED`**: The rule has automated unit tests covering threshold boundaries and benign cases, passes synthetic evaluation scenarios with 100% precision and recall, and has an empirical Atomic Red Team test procedure. |
| `docs/COVERAGE_MATRIX.md` | 17 | `0%` | \| **Total Detection Rules** \| 12 \| 100.0% \| |
| `docs/COVERAGE_MATRIX.md` | 19 | `0%` | \| **Rules with Unit Test Coverage** \| 12 \| 100.0% (273 passing tests) \| |
| `docs/COVERAGE_MATRIX.md` | 20 | `0%` | \| **Rules with Labeled Evaluation Scenarios** \| 12 \| 100.0% (24 paired scenarios) \| |
| `docs/COVERAGE_MATRIX.md` | 21 | `validated` | \| **Rule Validation Status** \| 12 `VALIDATED` / 0 `EXISTS-ONLY` \| 100.0% \| |
| `docs/COVERAGE_MATRIX.md` | 22 | `0%` | \| **Atomic Lab Runbook Specifications** \| 12 \| 100.0% \| |
| `docs/COVERAGE_MATRIX.md` | 31 | `validated` | \| `AUTH-001` \| **T1110.001** (Password Guessing) \| Security Event 4625, 4624 \| `tests/test_auth_sequence.py` \| `SCN-AUTH-001-MAL`<br>`SCN-AUTH-001-BEN` \| `T1110.001-1`<br>*(PENDING)* \| **VALIDATED** \| Does not detect Kerberos pre-authentication failures (Event 4771); requires NTLM/logon Event 4625/4624. Cannot correlate if IP is unpopulated (local logons). \| |
| `docs/COVERAGE_MATRIX.md` | 32 | `validated` | \| `AUTH-002` \| **T1110.003** (Password Spraying) \| Security Event 4625 \| `tests/test_password_spray.py` \| `SCN-AUTH-002-MAL`<br>`SCN-AUTH-002-BEN` \| `T1110.003-1`<br>*(PENDING)* \| **VALIDATED** \| Does not detect slow-and-low password sprays spaced beyond 300 seconds or distributed across rotating IP addresses. \| |
| `docs/COVERAGE_MATRIX.md` | 33 | `validated` | \| `AUTH-003` \| **T1110.001** (Distributed Brute Force) \| Security Event 4625 \| `tests/test_distributed_auth.py` \| `SCN-AUTH-003-MAL`<br>`SCN-AUTH-003-BEN` \| `T1110.001-2`<br>*(PENDING)* \| **VALIDATED** \| Does not correlate attacks rotating usernames concurrently with IP rotation; cannot distinguish mobile roaming without external GeoIP/ASN context. \| |
| `docs/COVERAGE_MATRIX.md` | 34 | `validated` | \| `PROC-001` \| **T1059.001** (PowerShell) \| Security 4688, PowerShell 4104 \| `tests/test_suspicious_process.py` \| `SCN-PROC-001-MAL`<br>`SCN-PROC-001-BEN` \| `T1059.001-1`<br>*(PENDING)* \| **VALIDATED** \| String matching on command-line flags can be bypassed by non-standard flag shorteners, environment variable obfuscation, or unmonitored script hosts. \| |
| `docs/COVERAGE_MATRIX.md` | 35 | `validated` | \| `USER-001` \| **T1136.001** (Local Account) \| Security Event 4720 \| `tests/test_new_rules.py` \| `SCN-USER-001-MAL`<br>`SCN-USER-001-BEN` \| `T1136.001-1`<br>*(PENDING)* \| **VALIDATED** \| Does not differentiate between legitimate administrative provisioning and unauthorized account creation without external HR/ticketing baseline. \| |
| `docs/COVERAGE_MATRIX.md` | 36 | `validated` | \| `GRP-001` \| **T1098** (Account Manipulation) \| Security Event 4732, 4728 \| `tests/test_new_rules.py` \| `SCN-GRP-001-MAL`<br>`SCN-GRP-001-BEN` \| `T1098-1`<br>*(PENDING)* \| **VALIDATED** \| Does not detect privilege escalation achieved through nested group memberships unless the destination group is monitored directly. \| |
| `docs/COVERAGE_MATRIX.md` | 37 | `validated` | \| `TASK-001` \| **T1053.005** (Scheduled Task) \| Security Event 4698 \| `tests/test_new_rules.py` \| `SCN-TASK-001-MAL`<br>`SCN-TASK-001-BEN` \| `T1053.005-1`<br>*(PENDING)* \| **VALIDATED** \| Requires Windows Security Audit Policy for 'Audit Other Object Access Events' to be explicitly enabled in GPO; otherwise Event 4698 is omitted. \| |
| `docs/COVERAGE_MATRIX.md` | 38 | `validated` | \| `SVC-001` \| **T1543.003** (Windows Service) \| System Event 7045 \| `tests/test_new_rules.py` \| `SCN-SVC-001-MAL`<br>`SCN-SVC-001-BEN` \| `T1543.003-1`<br>*(PENDING)* \| **VALIDATED** \| Legitimate software updaters and drivers frequently install services; allowlisting signed vendor binaries is necessary in production. \| |
| `docs/COVERAGE_MATRIX.md` | 39 | `validated` | \| `LOG-001` \| **T1070.001** (Clear Event Logs) \| Security 1102, System 104 \| `tests/test_new_rules.py` \| `SCN-LOG-001-MAL`<br>`SCN-LOG-001-BEN` \| `T1070.001-1`<br>*(PENDING)* \| **VALIDATED** \| Does not capture logs cleared prior to enabling log auditing or if an attacker disables the eventlog service directly via driver tampering. \| |
| `docs/COVERAGE_MATRIX.md` | 40 | `validated` | \| `POL-001` \| **T1562.002** (Disable Event Logging) \| Security Event 4719 \| `tests/test_new_rules.py` \| `SCN-POL-001-MAL`<br>`SCN-POL-001-BEN` \| `T1562.002-1`<br>*(PENDING)* \| **VALIDATED** \| Legitimate GPO updates can trigger Event 4719 across domain hosts during planned security policy rollouts. \| |
| `docs/COVERAGE_MATRIX.md` | 41 | `validated` | \| `PRIV-001` \| **T1078.002** (Domain Accounts) \| Security Event 4672 \| `tests/test_new_rules.py` \| `SCN-PRIV-001-MAL`<br>`SCN-PRIV-001-BEN` \| `T1078.002-1`<br>*(PENDING)* \| **VALIDATED** \| Legitimate local administrators logging in interactively generate Event 4672; requires correlation with approved administrative schedules. \| |
| `docs/COVERAGE_MATRIX.md` | 42 | `validated` | \| `PROC-002` \| **T1059** (Command & Scripting) \| Security Event 4688 \| `tests/test_new_rules.py` \| `SCN-PROC-002-MAL`<br>`SCN-PROC-002-BEN` \| `T1059-2`<br>*(PENDING)* \| **VALIDATED** \| Requires Windows Security Event 4688 with command-line auditing enabled via GPO; cannot observe in-memory DLL injection without EDR. \| |
| `docs/EVALUATION.md` | 4 | `validation` | **Validation Dataset**: `tests/datasets/scenarios.json` |
| `docs/EVALUATION.md` | 6 | `0%` | **Scenarios Passed**: 24 (100.0%) |
| `docs/EVALUATION.md` | 7 | `0%` | **Scenarios Failed**: 0 (0.0%) |
| `docs/EVALUATION.md` | 13 | `precision` | \| Rule ID \| Rule Name \| TP \| FP \| FN \| TN \| Precision \| Recall \| F1 Score \| FPR \| Evaluation Status \| |
| `docs/EVALUATION.md` | 15 | `validated` | \| `AUTH-001` \| Suspicious Authentication Sequence \| 1 \| 0 \| 0 \| 23 \| 100.0% \| 100.0% \| 100.0% \| 0.0% \| VALIDATED \| |
| `docs/EVALUATION.md` | 16 | `validated` | \| `AUTH-002` \| Password Spraying Indicator \| 1 \| 0 \| 0 \| 23 \| 100.0% \| 100.0% \| 100.0% \| 0.0% \| VALIDATED \| |
| `docs/EVALUATION.md` | 17 | `validated` | \| `AUTH-003` \| Distributed Authentication Attempts \| 1 \| 0 \| 0 \| 23 \| 100.0% \| 100.0% \| 100.0% \| 0.0% \| VALIDATED \| |
| `docs/EVALUATION.md` | 18 | `validated` | \| `PROC-001` \| Suspicious Command-Line Indicator \| 1 \| 0 \| 0 \| 23 \| 100.0% \| 100.0% \| 100.0% \| 0.0% \| VALIDATED \| |
| `docs/EVALUATION.md` | 19 | `validated` | \| `USER-001` \| Local User Account Created \| 1 \| 0 \| 0 \| 23 \| 100.0% \| 100.0% \| 100.0% \| 0.0% \| VALIDATED \| |
| `docs/EVALUATION.md` | 20 | `validated` | \| `GRP-001` \| User Added to Privileged Group \| 1 \| 0 \| 0 \| 23 \| 100.0% \| 100.0% \| 100.0% \| 0.0% \| VALIDATED \| |
| `docs/EVALUATION.md` | 21 | `validated` | \| `TASK-001` \| Scheduled Task Persistence Indicator \| 1 \| 0 \| 0 \| 23 \| 100.0% \| 100.0% \| 100.0% \| 0.0% \| VALIDATED \| |
| `docs/EVALUATION.md` | 22 | `validated` | \| `SVC-001` \| Suspicious Windows Service Installed \| 1 \| 0 \| 0 \| 23 \| 100.0% \| 100.0% \| 100.0% \| 0.0% \| VALIDATED \| |
| `docs/EVALUATION.md` | 23 | `validated` | \| `LOG-001` \| Windows Event Log Cleared \| 1 \| 0 \| 0 \| 23 \| 100.0% \| 100.0% \| 100.0% \| 0.0% \| VALIDATED \| |
| `docs/EVALUATION.md` | 24 | `validated` | \| `POL-001` \| Windows Audit Policy Tampered \| 1 \| 0 \| 0 \| 23 \| 100.0% \| 100.0% \| 100.0% \| 0.0% \| VALIDATED \| |
| `docs/EVALUATION.md` | 25 | `validated` | \| `PRIV-001` \| High-Risk Privileges Assigned to Account \| 1 \| 0 \| 0 \| 23 \| 100.0% \| 100.0% \| 100.0% \| 0.0% \| VALIDATED \| |
| `docs/EVALUATION.md` | 26 | `validated` | \| `PROC-002` \| Suspicious Process Lineage Spawned from Office/Script Host \| 1 \| 0 \| 0 \| 23 \| 100.0% \| 100.0% \| 100.0% \| 0.0% \| VALIDATED \| |
| `docs/EVALUATION.md` | 63 | `validated` | - **Evaluation Dataset**: Each rule is validated against paired scenarios: one genuine malicious indicator sequence and at least one benign lookalike (e.g. administrator bulk tasks, patch installations, roaming IPs). |
| `docs/EVALUATION.md` | 66 | `validated` | - `VALIDATED`: Scenario executed with 100% precision and recall on the evaluation corpus. |
| `docs/PROJECT_ROADMAP.md` | 6 | `validation` | **Platform**: Deterministic Cybersecurity Detection Validation & SOC Operations Platform |
| `docs/PROJECT_ROADMAP.md` | 17 | `verified` | M10["Milestone 10<br/>Data Integrity & Mock Audit<br/><b>[Verified Complete]</b>"] |
| `docs/PROJECT_ROADMAP.md` | 18 | `verified` | M11["Milestone 11<br/>Local Real-Time Monitoring<br/><b>[Verified Complete]</b>"] |
| `docs/PROJECT_ROADMAP.md` | 19 | `verified` | M12["Milestone 12<br/>Detection Quality & Reliability<br/><b>[Verified Complete]</b>"] |
| `docs/PROJECT_ROADMAP.md` | 20 | `verified` | M13["Milestone 13<br/>End-to-End SOC Workflow<br/><b>[Verified Complete]</b>"] |
| `docs/PROJECT_ROADMAP.md` | 21 | `verified` | M14["Milestone 14<br/>Final Security & Readiness<br/><b>[Verified Complete]</b>"] |
| `docs/PROJECT_ROADMAP.md` | 35 | `verified` | \| **Milestone 10** \| Data Integrity & Mock-Data Audit \| **Verified Complete** \| DB metric tracing, elimination of unpersisted mock states \| 5 data integrity tests + full suite pass \| |
| `docs/PROJECT_ROADMAP.md` | 36 | `verified` | \| **Milestone 11** \| Automatic Local Real-Time Monitoring \| **Verified Complete** \| Local Windows Event collection, normalizer, watermarks \| 5 collector tests + live OS test \| |
| `docs/PROJECT_ROADMAP.md` | 37 | `validation` | \| **Milestone 12** \| Detection Quality & Reliability \| **Verified Complete** \| Detection rule benchmarks, boundary tests, confusion matrix \| 15 quality tests + 32 validation scenarios \| |
| `docs/PROJECT_ROADMAP.md` | 75 | `verified` | - **Status**: **Verified Complete** |
| `docs/PROJECT_ROADMAP.md` | 86 | `validation` | 5. **Dynamic Benchmark Status**: Replaced static fallback benchmark values in `OverviewPage.tsx` and `DetectionCenterPage.tsx` with dynamic calculations from `ValidationSuiteResponse`. Added `GET /sources/runs/all` endpoint to eliminate client-side slicing. |
| `docs/PROJECT_ROADMAP.md` | 90 | `precision` | - `test_overview_summary_integrity_and_dynamic_metrics`: Validates dynamic precision, recall, and scenario metrics from backend. |
| `docs/PROJECT_ROADMAP.md` | 95 | `verified` | - **Frontend Verification**: TypeScript compilation and production build verified with 0 errors (`tsc -b && vite build` in ~1.08s). |
| `docs/PROJECT_ROADMAP.md` | 98 | `verified` | - None. Milestone 10 verified complete. |
| `docs/PROJECT_ROADMAP.md` | 104 | `verified` | - **Status**: **Verified Complete** |
| `docs/PROJECT_ROADMAP.md` | 130 | `verified` | - **Status**: **Verified Complete** |
| `docs/PROJECT_ROADMAP.md` | 131 | `precision` | - **Lead Focus**: Quantitative precision, recall, false positive, and boundary testing across all detection rules. |
| `docs/PROJECT_ROADMAP.md` | 137 | `validation` | 1. **Empirical Quality Metrics**: Report mathematically grounded True Positives (TP), False Positives (FP), True Negatives (TN), False Negatives (FN), Precision, Recall, and F1 scores across labeled validation datasets. |
| `docs/PROJECT_ROADMAP.md` | 143 | `validation` | 3. **Truth in Metrics**: Clear architectural documentation distinguishing synthetic benchmark validation (verifying algorithmic deterministic rule execution) from real-world adversarial detection efficacy. |
| `docs/PROJECT_ROADMAP.md` | 152 | `precision` | - `test_per_rule_confusion_matrix_mathematical_precision`: Empirically asserts mathematical precision ($1.0$), recall ($1.0$), and F1 score ($1.0$) against labeled multi-rule test corpus. |
| `docs/PROJECT_ROADMAP.md` | 154 | `validation` | - **Validation Runner Benchmarks**: 32 deterministic scenarios in `data/validation/scenarios.json` passing 100% via `traceproof/validation/runner.py`. |
| `docs/PROJECT_ROADMAP.md` | 157 | `verified` | - None. Milestone 12 verified complete. |
| `docs/PROJECT_ROADMAP.md` | 163 | `verified` | - **Status**: **Verified Complete** |
| `docs/PROJECT_ROADMAP.md` | 164 | `validation` | - **Lead Focus**: Unbroken forensic lifecycle validation across cold service restarts. |
| `docs/PROJECT_ROADMAP.md` | 173 | `accurate` | 3. **Export Integrity**: Exported incident reports (Markdown and JSON) accurately reproduce linked alerts, chronological evidence timelines, analyst notes, and executive summaries. |
| `docs/PROJECT_ROADMAP.md` | 179 | `verified` | - `test_rbac_and_private_case_isolation_guards`: Enforces 403 Forbidden on anonymous mutations, verifies 404 BOLA/IDOR protection on private case details, timelines, notes, and reports for unauthenticated callers, while granting verified access to authenticated analysts. |
| `docs/PROJECT_ROADMAP.md` | 182 | `verified` | - None. Milestone 13 verified complete. |
| `docs/PROJECT_ROADMAP.md` | 188 | `verified` | - **Status**: **Verified Complete** *(v1.0 Local Release Ready)* |
| `docs/PROJECT_ROADMAP.md` | 192 | `validation` | Execute a final, rigorous security and operational readiness review of TraceProof. Confirm that all authentication, authorization, data isolation, input validation, and logging controls meet production standards. Document remaining limitations, deployment instructions, and disaster recovery procedures. |
| `docs/PROJECT_ROADMAP.md` | 198 | `production` | - Verification of session cookie flags (`HttpOnly`, `SameSite=Lax`, `Secure` in production). |
| `docs/PROJECT_ROADMAP.md` | 199 | `production` | - Review of CORS headers (restricted to local loopback `127.0.0.1` / `localhost`) and production OpenAPI schema hiding (`TRACEPROOF_ENV=production`). |
| `docs/PROJECT_ROADMAP.md` | 201 | `production` | - Clean production frontend build (`npm run build`) with zero TypeScript errors or broken asset references (built in 1.01s). |
| `docs/PROJECT_ROADMAP.md` | 202 | `100%` | - Full automated backend test suite passing with 100% success rate (**199 passed, 0 failed** across 17 test modules). |
| `docs/PROJECT_ROADMAP.md` | 214 | `production` | - Production docs hiding and internal path sanitization. |
| `docs/PROJECT_ROADMAP.md` | 218 | `validation` | - **Local Platform Launchers**: Created `start_traceproof.py` and `run_local.bat` with prerequisite validation (Python 3.10+, Node.js 18+, npm), database migration initialization, Windows channel diagnostic, and loopback binding. |
| `docs/PROJECT_ROADMAP.md` | 222 | `verified` | - None. All Milestones 10 through 14 verified complete. |
| `docs/PROJECT_ROADMAP.md` | 226 | `verified` | ## 3. Verified Repository Metrics |
| `docs/REPO_AUDIT.md` | 28 | `validation` | - `traceproof/cli.py`: Command-line interface entry points for detection (`traceproof detect`) and validation benchmarking (`traceproof validate`). |
| `docs/REPO_AUDIT.md` | 29 | `validation` | - `traceproof/validation/runner.py`: Synthetic scenario runner evaluating ground truth against detection engine outputs. |
| `docs/REPO_AUDIT.md` | 36 | `validation` | - `traceproof/collector/permissions.py`: Operating mode validation (`public_demo` vs `local_monitoring`), diagnostic probing, and token-gated UAC elevation helpers. |
| `docs/REPO_AUDIT.md` | 72 | `validation` | - `tests/test_validation_runner.py`: Synthetic validation corpus execution and confusion matrix calculation. |
| `docs/SECURITY_CONTROLS.md` | 3 | `verified` | **Status**: Verified & Enforced |
| `docs/SECURITY_CONTROLS.md` | 29 | `validated` | [ Validated Operational RBAC Layer ] |
| `docs/SECURITY_CONTROLS.md` | 39 | `validation` | \| Method \| Endpoint \| Auth Required \| Enforced Role \| Data Sensitivity \| Input Validation / Limit \| Security Safeguards \| |
| `docs/SECURITY_CONTROLS.md` | 45 | `validation` | \| `PATCH`\| `/api/v1/alerts/{alert_id}/status` \| Yes \| Analyst \| High (Operational Triage) \| Pydantic Schema, allowed states \| Mutating state machine validation; 403 on unauthenticated \| |
| `docs/SECURITY_CONTROLS.md` | 50 | `validation` | \| `PATCH`\| `/api/v1/cases/{case_id}/status` \| Yes \| Analyst \| High (Incident Lifecycle) \| Allowed status validation \| 403 on unauthenticated \| |
| `docs/SECURITY_CONTROLS.md` | 73 | `validation` | \| `DELETE`\| `/api/v1/auth/sessions/{id}`\| Yes \| Authenticated User \| Medium (Session Invalidation)\| Path lookup \| **IDOR Protected**: Verifies calling user owns targeted session before revoking \| |
| `docs/SECURITY_CONTROLS.md` | 87 | `production` | \| **TP-SEC-001** \| **Unauthenticated Role Spoofing**: Backend accepted raw `X-TraceProof-Role: admin` header without credential verification. \| **Critical** \| `traceproof/api/deps.py`, `traceproof/api/config.py` \| Required Bearer token or API key authentication against configured token sets (`TRACEPROOF_ADMIN_TOKEN`, `TRACEPROOF_ANALYST_TOKEN`). Blocked role header spoofing in production environments. \| |
| `docs/SECURITY_CONTROLS.md` | 91 | `production` | \| **TP-SEC-005** \| **OpenAPI Schema Disclosure in Production**: Swagger UI (`/docs`) and ReDoc (`/redoc`) exposed internal schemas unconditionally. \| **Low** \| `traceproof/api/app.py`, `traceproof/api/config.py` \| Automatically disabled `/docs`, `/redoc`, and `/openapi.json` when `TRACEPROOF_ENV=production` unless explicitly overridden. \| |
| `docs/SECURITY_CONTROLS.md` | 105 | `100%` | - **Total Test Suite**: **174 automated tests** (100% passing) |
| `docs/TESTING_AND_STABILIZATION_REPORT.md` | 37 | `production` | - **Frontend Production Build**: `cd frontend && npm run build` |
| `docs/TESTING_AND_STABILIZATION_REPORT.md` | 44 | `validation` | - `tests/test_validation_runner.py`: 15 passed. |
| `docs/TESTING_AND_STABILIZATION_REPORT.md` | 59 | `verified` | - **Verification**: Verified via direct script invocation and launcher diagnostic. All 4 channels are now accurately evaluated on launcher startup. |
| `docs/TESTING_AND_STABILIZATION_REPORT.md` | 74 | `validation` | \| **Detection Validation Runner** \| `python -m traceproof validate` \| 32/32 \| 0 \| **PASS** \| |
| `docs/TESTING_AND_STABILIZATION_REPORT.md` | 75 | `production` | \| **Frontend Production Build** \| `tsc -b && vite build` \| 2,374 modules \| 0 \| **PASS** \| |
| `docs/TESTING_AND_STABILIZATION_REPORT.md` | 145 | `validation` | - **Validation Dataset (`scenarios.json`)**: |
| `docs/TESTING_AND_STABILIZATION_REPORT.md` | 149 | `production` | - **Notice**: A prominent disclaimer is rendered distinguishing synthetic ground-truth benchmark metrics from production adversarial noise immunity. |
| `docs/TESTING_AND_STABILIZATION_REPORT.md` | 152 | `verified` | - All transitions persisted and verified across full backend restart. |
| `docs/TESTING_AND_STABILIZATION_REPORT.md` | 167 | `accurate` | \| **Security Log Perms** \| Security log permissions accurately diagnosed as `PERMISSION_DENIED` \| **PASS** \| |
| `docs/TESTING_AND_STABILIZATION_REPORT.md` | 168 | `verified` | \| **Live Event Trace** \| Harmless PowerShell event verified across all 7 pipeline stages \| **PASS** \| |
| `docs/TESTING_AND_STABILIZATION_REPORT.md` | 171 | `verified` | \| **SQLite Health** \| `PRAGMA integrity_check` returns `ok`; online backup verified \| **PASS** \| |
| `docs/TESTING_AND_STABILIZATION_REPORT.md` | 172 | `validation` | \| **Detection Quality** \| 32/32 scenarios pass in validation runner \| **PASS** \| |
| `docs/TESTING_AND_STABILIZATION_REPORT.md` | 174 | `production` | \| **Frontend Build** \| TypeScript compiles; production Vite bundle succeeds (0 errors) \| **PASS** \| |
| `docs/TESTING_AND_STABILIZATION_REPORT.md` | 182 | `production` | 2. **Vite Production Chunk Size Warning**: |
| `docs/TESTING_AND_STABILIZATION_REPORT.md` | 191 | `verified` | The TraceProof platform is stabilized, fully tested, and verified on the local host. All 215 backend tests pass, the frontend builds cleanly, database integrity is verified, and genuine local Windows event collection is operating as designed. TraceProof is ready for the next release-preparation step. |
| `docs/VERIFICATION.md` | 53 | `228` | - **Total Tests Executed**: 228 |
| `docs/VERIFICATION.md` | 54 | `228` | - **Passed**: 228 |
| `docs/VERIFICATION.md` | 89 | `100%` | \| **Total** \| **228** \| **100% PASS** \| |
| `docs/VERIFICATION.md` | 91 | `production` | ### 2.2 Frontend Production Build |
| `docs/VERIFICATION.md` | 100 | `production` | vite v5.4.14 building for production... |
| `rules/sigma/priv_001_special_privilege_assigned.yml` | 2 | `f1` | id: b41289cf-12e0-4a81-9b24-78326a10df11 |
| `rules/sigma/proc_002_office_spawn_cmd.yml` | 2 | `f1` | id: e2b6d7c8-47a1-4328-98e3-f187a2d42189 |

**Total Claim Occurrences Audited**: 120
