# TraceProof — Security Controls & Least-Privilege Access Specification

**Status**: Verified & Enforced  
**Scope**: SOC Operations, Detection Engineering, and Incident Investigation Platform  
**Target Environment**: Laboratory & Public Demonstration Platform  
**Milestone**: Milestone 9 Backend Security Baseline Completed  

---

## 1. Architectural Security Demarcation

TraceProof is engineered with strict architectural separation between **Public Demonstration Browsing** and **Authorized Enterprise Security Operations**:

```
[ Public Web Visitor ]
        │  (Unauthenticated / Anonymous)
        ▼
   [ Least-Privilege Read-Only Demo Guardrail ]
        │
        ├─► [ Allowed ] Browsing Isolated Ground-Truth Telemetry (GET /alerts, /cases [demo only], /detections)
        │
        ├─► [ Isolated (404 Not Found) ] Private Customer / Incident Cases (IDOR/BOLA Protection)
        │
        └─► [ Blocked (403 Forbidden) ] Operational Mutations (POST /cases, PATCH /alerts, POST /sources)

[ Authorized Operator ]
        │  (Authorization: Bearer <token>  OR  X-API-Key: <key>)
        ▼
   [ Validated Operational RBAC Layer ]
        │
        ├─► Analyst: Triage Alerts, Create/View Private Cases, Append Investigation Notes, Simulate Playbooks
        └─► Admin  : Telemetry Source Registration, Protected System Configurations
```

---

## 2. API Endpoint Security Matrix

| Method | Endpoint | Auth Required | Enforced Role | Data Sensitivity | Input Validation / Limit | Security Safeguards |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/health` | No | Public / Any | Low (Platform Health) | None | Sanitized DB label (`isolated_demo` vs `operational_repository`), no filesystem paths |
| `GET` | `/api/v1/overview/summary` | No | Public / Any | Medium (Aggregated Metrics) | None | Hides private cases from unauthenticated callers; file paths sanitized to basename |
| `GET` | `/api/v1/alerts` | No | Public / Any | Low (Synthetic Log Alerts) | Query param limits (1-500) | Parameterized SQLite queries |
| `GET` | `/api/v1/alerts/{alert_id}` | No | Public / Any | Low (Synthetic Log Detail) | String regex / lookup | 404 on missing record |
| `PATCH`| `/api/v1/alerts/{alert_id}/status` | Yes | Analyst | High (Operational Triage) | Pydantic Schema, allowed states | Mutating state machine validation; 403 on unauthenticated |
| `PATCH`| `/api/v1/alerts/{alert_id}/assign` | Yes | Analyst | High (Operator Assignment) | Pydantic Schema, max 100 chars | 403 on unauthenticated |
| `GET` | `/api/v1/cases` | No | Public / Any | High (Investigation Records) | Status query filter | **Data Isolation**: Public visitors only receive `classification='demo'`; private cases hidden |
| `POST`| `/api/v1/cases` | Yes | Analyst | High (Incident Creation) | Max 200 char title, 5000 char summary | Classification support (`demo` vs `private`); 403 on unauthenticated |
| `GET` | `/api/v1/cases/{case_id}` | No | Public / Any | High (Incident Evidence) | Path lookup | **BOLA/IDOR Prevention**: Returns 404 for private cases to public callers |
| `PATCH`| `/api/v1/cases/{case_id}/status` | Yes | Analyst | High (Incident Lifecycle) | Allowed status validation | 403 on unauthenticated |
| `PATCH`| `/api/v1/cases/{case_id}/summary`| Yes | Analyst | High (Incident Lifecycle) | Max 5000 chars | 403 on unauthenticated |
| `POST`| `/api/v1/cases/{case_id}/alerts` | Yes | Analyst | High (Evidence Linkage) | List of alert IDs | Idempotent set correlation; 403 on unauthenticated |
| `GET` | `/api/v1/cases/{case_id}/timeline`| No | Public / Any | High (Evidence Correlation)| Path lookup | Returns 404 for private cases to public callers |
| `GET` | `/api/v1/cases/{case_id}/notes` | No | Public / Any | High (Analyst Observations)| Path lookup | Returns 404 for private cases to public callers |
| `POST`| `/api/v1/cases/{case_id}/notes` | Yes | Analyst | High (Analyst Observations)| Max 10000 chars | 403 on unauthenticated |
| `GET` | `/api/v1/cases/{case_id}/report`| No | Public / Any | High (Incident Executive Brief)| `markdown` or `json` enum | Returns 404 for private cases to public callers; untrusted log output escaped |
| `GET` | `/api/v1/detections` | No | Public / Any | Low (MITRE Rule Specs) | None | Read-only static catalog |
| `POST`| `/api/v1/detections/validate` | No | Public / Any | Low (Quality Test Bench) | Optional rule filter | Read-only benchmark harness execution against synthetic corpus |
| `GET` | `/api/v1/sources` | No | Public / Any | Low (Source Registry) | None | Public registry overview |
| `POST`| `/api/v1/sources` | Yes | **Admin** | High (Pipeline Registration)| Pydantic Schema | Admin-only restriction; duplicate conflict (409) check |
| `GET` | `/api/v1/sources/{id}/runs` | No | Public / Any | Low (Telemetry Audit) | Query limit (1-200) | `file_path` sanitized to basename only (no server directory disclosure) |
| `POST`| `/api/v1/sources/{id}/ingest`| Yes | Analyst | High (Telemetry Injection) | 5MB streaming cap, `.json`/`.jsonl` | **DoS Protection**: Streamed in 64KB chunks; aborts at 5MB with 413; path traversal stripped |
| `GET` | `/api/v1/playbooks` | No | Public / Any | Low (SOP Guidelines) | None | Read-only standard procedures |
| `GET` | `/api/v1/playbooks/{id}` | No | Public / Any | Low (SOP Guidelines) | Path lookup | 404 on missing playbook |
| `POST`| `/api/v1/playbooks/{id}/simulate`| Yes | Analyst | Medium (Simulation Run) | Pydantic Schema | Safe simulation (dry-run); 403 on unauthenticated |
| `POST`| `/api/v1/auth/register` | No | Public / Unauth | Sensitive (Account Creation) | Min 8 chars password, regex username | Registers with least-privileged role `viewer`; prevents self-assignment of operational roles |
| `POST`| `/api/v1/auth/login` | No | Public / Unauth | Sensitive (Authentication) | Brute-force rate limiting (5 attempts) | Generic 401 error message; sets HttpOnly/SameSite/Secure session cookie |
| `POST`| `/api/v1/auth/logout` | No | Public / Authenticated | Low (Session Revocation) | None | Revokes active server session from database; clears cookie |
| `GET` | `/api/v1/auth/me` | No | Public / Authenticated | Low (Identity Query) | None | Returns public status or authenticated profile/role |
| `PATCH`| `/api/v1/auth/profile` | Yes | Authenticated User | High (User Profile) | Display name & email schema | Verifies ownership; prevents modifying user ID, role, or permissions |
| `POST`| `/api/v1/auth/password` | Yes | Authenticated User | Sensitive (Credential Update) | Current + new password | Verifies current password; updates scrypt hash; invalidates other sessions |
| `GET` | `/api/v1/auth/sessions` | Yes | Authenticated User | Medium (Session Inventory) | None | Returns only active sessions owned by calling user |
| `DELETE`| `/api/v1/auth/sessions/{id}`| Yes | Authenticated User | Medium (Session Invalidation)| Path lookup | **IDOR Protected**: Verifies calling user owns targeted session before revoking |
| `GET` | `/api/v1/auth/users` | Yes | **Admin** | High (User Management) | Query limits | Administrator-only user account directory |
| `PATCH`| `/api/v1/auth/users/{id}/role` | Yes | **Admin** | Critical (Privilege Promotion)| Target role enum | Administrator role promotion workflow (viewer -> analyst / admin) |
| `GET` | `/api/v1/collector/status` | No | Public / Any | Low (Host Collector State) | None | Reports machine hostname, channel accessibility, permission guidance, and watermarks |
| `POST`| `/api/v1/collector/poll` | No | Public / Any | Medium (Trigger Poll Cycle)| None | Executes collection cycle on accessible channels without exposing sensitive event streams |
| `POST`| `/api/v1/collector/start` | Yes | Analyst | High (Background Loop State)| None | Starts background collector daemon; 403 on unauthenticated |
| `POST`| `/api/v1/collector/stop` | Yes | Analyst | High (Background Loop State)| None | Stops background collector daemon; 403 on unauthenticated |

---

## 3. Confirmed Vulnerabilities and Resolved Mitigations

| Vulnerability ID | Vulnerability Description | Severity | Target File(s) | Fix Implemented |
| :--- | :--- | :--- | :--- | :--- |
| **TP-SEC-001** | **Unauthenticated Role Spoofing**: Backend accepted raw `X-TraceProof-Role: admin` header without credential verification. | **Critical** | `traceproof/api/deps.py`, `traceproof/api/config.py` | Required Bearer token or API key authentication against configured token sets (`TRACEPROOF_ADMIN_TOKEN`, `TRACEPROOF_ANALYST_TOKEN`). Blocked role header spoofing in production environments. |
| **TP-SEC-002** | **Broken Object-Level Authorization (BOLA / IDOR)**: Private investigation cases accessible to unauthenticated public visitors knowing or guessing the case ID. | **High** | `traceproof/models/case.py`, `traceproof/storage/db.py`, `traceproof/storage/repository.py`, `traceproof/api/routes/cases.py` | Added `classification` attribute (`demo` vs `private`). Filtered out `private` cases for public roles in listings and returned `HTTP 404 Not Found` for direct item, timeline, notes, and report requests. |
| **TP-SEC-003** | **Unbounded Memory Buffering DoS**: Uploaded telemetry files buffered entirely into RAM before size checking. | **Medium** | `traceproof/api/routes/sources.py` | Replaced buffered `.read()` with chunked streaming (64KB chunks) terminating immediately with `HTTP 413 Content Too Large` if cumulative size exceeds 5MB. |
| **TP-SEC-004** | **Internal Database & Directory Disclosure**: `/health` and `/overview/summary` endpoints returned internal `.db` filenames and raw host server filesystem paths. | **Medium** | `traceproof/api/routes/health.py`, `traceproof/api/routes/overview.py`, `traceproof/api/routes/sources.py` | Sanitized database target to opaque identifiers (`isolated_demo` / `operational_repository`). Sanitized ingestion run paths using `Path(p).name`. |
| **TP-SEC-005** | **OpenAPI Schema Disclosure in Production**: Swagger UI (`/docs`) and ReDoc (`/redoc`) exposed internal schemas unconditionally. | **Low** | `traceproof/api/app.py`, `traceproof/api/config.py` | Automatically disabled `/docs`, `/redoc`, and `/openapi.json` when `TRACEPROOF_ENV=production` unless explicitly overridden. |
| **TP-SEC-006** | **Unbounded Input String Resource Depletion**: Case creation and note endpoints lacked explicit maximum string length caps. | **Low** | `traceproof/api/schemas.py` | Added Pydantic `Field(max_length=...)` bounds across titles (200), summaries (5000), notes (10000), and analyst IDs (100). |
| **TP-SEC-007** | **Missing User Account System & Server Sessions**: Relying solely on static API keys or role tokens prevented individual account attribution, self-service management, or standard browser session security. | **High** | `traceproof/auth/`, `traceproof/storage/schema.sql`, `traceproof/api/routes/auth.py` | Implemented complete account and session engine with `hashlib.scrypt` password hashing, timing-resistant comparison, 32-byte cryptographically unpredictable session tokens stored in HttpOnly/SameSite cookies, account enumeration defense, and rate-limiting. |
| **TP-SEC-008** | **Uncontrolled Self-Registration Privilege Assignment**: Public registration could permit attackers to self-assign analyst or administrator roles. | **High** | `traceproof/api/routes/auth.py`, `traceproof/api/deps.py` | Enforced least-privileged default role `UserRole.VIEWER` on registration (isolated read-only demo access). Established explicit administrator-only role promotion endpoint (`PATCH /api/v1/auth/users/{user_id}/role`). |

---

## 4. Verification & Testing

TraceProof includes comprehensive test suites spanning identity, authorization, live telemetry, and detection:
- **Local Collector Suite**: `tests/test_local_collector.py` (5 automated integration tests for XML normalization, watermark progression, channel status, and detection engine triggering)
- **Account System Suite**: `tests/test_account_system.py` (14 automated security tests)
- **Security Baseline Suite**: `tests/test_security_baseline.py` (13 automated security tests)
- **Detection & Core Suite**: 142 automated tests across rule packs, engine, and SOC operations
- **Total Test Suite**: **174 automated tests** (100% passing)
- **Command**: `python -m pytest tests/`
- **Frontend Verification**: `npm run build` completed with 0 errors (`tsc -b && vite build` in ~1.09s). Visual design strictly frozen.

---

## 5. Local Real-Time Security Event Collector Controls

### 5.1 Architecture and Machine Boundaries

The TraceProof Local Collector operates strictly on the host operating system where the TraceProof Python backend is executing:

```
[ Local Windows OS Host: OMAWACHAT07 ]
  │
  ├─► Windows Event Log Service (wevtutil)
  │     ├── Security Log (Auditing, Logons, Process Creation 4688)
  │     ├── Windows PowerShell (Host Engine 400 / 600)
  │     ├── Microsoft-Windows-PowerShell/Operational (Script Block 4104)
  │     └── System (Service Control Manager 7045)
  │
  ▼
[ TraceProof Collector Engine (daemon thread) ]
  │  Runs under un-elevated user account
  │  Uses EventRecordID watermark indexing
  │
  ├─► Schema Normalization (SecurityEvent)
  ├─► Deduplication & Idempotent SQLite Persistence
  └─► Real-Time DetectionEngine Rule Evaluation
        │
        ├─► Generated Alerts (PROC-001, AUTH-001, etc.)
        └─► React Frontend Auto-Poll Toast Notification
```

- **Boundary Enforcement**: The collector strictly interrogates `socket.gethostname()`. It collects events from the local machine where the server process runs.
- **Client Isolation**: Web browser clients connecting remotely to the TraceProof web interface cannot have their local endpoint logs collected unless an explicit endpoint agent or Windows Event Forwarding (WEF) subscription is configured. The UI clearly labels this architectural boundary in the Local Monitor diagnostic modal.

### 5.2 Least-Privilege Windows Permissions

TraceProof does **not** require the FastAPI backend or web server to execute with Administrator privileges:

1. **Standard User Channels**:
   - `Windows PowerShell` (Events 400, 600)
   - `Microsoft-Windows-PowerShell/Operational` (Event 4104)
   - `System` (Event 7045)
   - *Status*: Accessible immediately under standard, non-elevated user accounts. Process executions and script block evaluations execute without privilege escalation.

2. **Security Channel Access**:
   - `Security` (Events 4624, 4625, 4688)
   - *Access Control*: Protected by Windows DACL. If TraceProof is started under a non-elevated user, the collector catches the `Access is denied` returncode, classifies the channel state as `PERMISSION_DENIED`, and sets overall collector status to `PARTIAL`.
   - *Least-Privilege Remediation*: To grant read access to the Security channel without running as Administrator, add the service user account to the built-in Windows `Event Log Readers` local group:
     ```powershell
     net localgroup "Event Log Readers" $env:USERNAME /add
     ```
     *(Requires sign-out and sign-in to take effect).*

### 5.3 Monitored Windows Event Channels

| Channel | Monitored Event IDs | TraceProof Normalized Event Type | Extracted Security Telemetry |
| :--- | :--- | :--- | :--- |
| **Security** | `4624` (Logon Success)<br>`4625` (Logon Failure)<br>`4688` (Process Creation) | `authentication:logon:success`<br>`authentication:logon:failure`<br>`process:spawn:success` | Subject/Target User, LogonType, IpAddress, NewProcessName, CommandLine |
| **Windows PowerShell** | `400` (Engine Lifecycle)<br>`600` (Provider Lifecycle) | `process:spawn:success` | HostApplication (full PowerShell invocation command line), HostName |
| **Microsoft-Windows-PowerShell/Operational** | `4104` (Script Block Execution) | `process:exec:success` | ScriptBlockText (analyzed against PROC-001 obfuscation and download cradles), Path |
| **System** | `7045` (Service Installed) | `process:service_installed` | ServiceName, ImagePath, ServiceType, StartType |

### 5.4 Watermark Progression & Duplicate Ingestion Prevention

To guarantee idempotent, gapless ingestion across restarts and rapid polling cycles:
- **Persistent Watermarks**: Channel watermarks are recorded in SQLite (`collector_watermarks`: `channel`, `last_record_id`, `last_event_time`, `events_collected`, `updated_at`).
- **XPath Scoping**: Ingestion queries use exact XPath predicates:
  `*[System[({filter_expr}) and EventRecordID > {last_record_id}]]`
- **Idempotent Insertion**: Each normalized event is inserted via SQLite queries ensuring duplicate record IDs per channel are ignored (`INSERT OR IGNORE`).
- **Targeted Detection**: The `DetectionEngine` evaluates rules strictly against newly inserted events, ensuring previously ingested log entries do not re-trigger alerts upon collector service restarts.
