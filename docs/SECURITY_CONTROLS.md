# TraceProof — Security Controls & Least-Privilege Access Specification

**Status**: Verified & Enforced  
**Scope**: SOC Operations, Detection Engineering, and Incident Investigation Platform  
**Target Environment**: Laboratory & Public Demonstration Platform  

---

## 1. Architectural Security Demarcation

TraceProof is designed with an explicit architectural separation between **Public Demonstration Browsing** and **Authorized Enterprise Security Operations**:

```
[ Public Web Visitor ]
        │  (Unauthenticated / No Session)
        ▼
   [ Least-Privilege Read-Only Demo Guardrail ]
        │
        ├─► [ Allowed ] Browsing Isolated Ground-Truth Telemetry (GET /alerts, /cases, /detections)
        │
        └─► [ Blocked (403 Forbidden) ] Mutating Operations (POST /cases, PATCH /alerts, POST /sources)

[ Authorized Operator ]
        │  (X-TraceProof-Role: analyst | admin  OR  Bearer Token)
        ▼
   [ Validated Operational RBAC Layer ]
        │
        ├─► Analyst: Triage Alerts, Append Investigation Notes, Trigger Playbook Simulations
        └─► Admin  : Telemetry Source Registration, Protected System Configurations
```

---

## 2. Assessment of Missing Controls & Public Exposure Mitigation

A formal inspection of the existing codebase confirms that full enterprise identity integration has not yet been built:

| Security Domain | Current Baseline Implementation | Missing Enterprise Controls | Mitigation Enforced |
| :--- | :--- | :--- | :--- |
| **User Authentication** | Identity headers (`X-TraceProof-Role`, Bearer tokens) | Enterprise Identity Provider (OIDC, SAML, Azure AD), password hashing, MFA | **Public Demo Read-Only Guardrail**: Anonymous internet callers default to `UserRole.PUBLIC` and are strictly barred from write operations. |
| **Session Management** | Stateless per-request headers | Cryptographically signed, expiring JWTs / secure HttpOnly cookies | Unauthenticated mutation attempts return `403 Forbidden`. |
| **Authorization (RBAC)** | Role verification dependencies (`require_analyst_permission`, `require_admin_permission`) | Database-backed user-to-group role mappings, granular fine-grained ACLs | Role hierarchy enforced at backend routing layer before any repository mutation is executed. |
| **Abuse Protection** | File-size upload caps (5MB max) and schema validation | Distributed rate limiting (Token Bucket / Redis), Web Application Firewall (WAF) | Mutating endpoints locked in public demonstration mode. |
| **Database Exposure** | Server-side SQLite accessed strictly via parameterized `EventRepository` queries | Client-side database exposure (Direct SQL drivers, WebAssembly SQLite) | **Strict encapsulation**: No browser client ever accesses the `.db` file directly; all interaction occurs over validated REST schemas. |

---

## 3. Least-Privilege Role Hierarchy

TraceProof enforces three distinct operational tiers:

### 1. `UserRole.PUBLIC` (Public Demo Visitor)
- **Privileges**: Read-Only.
- **Allowed Actions**:
  - View Security Operations Overview and prioritized metric breakdowns.
  - Browse and filter the SOC Alert Queue.
  - Review Alert Forensic Detail and configured vs. observed threshold comparisons.
  - Inspect Chronological Multi-Alert Investigation Timelines and append-only notes.
  - Inspect MITRE ATT&CK detection rule specifications.
  - Review 32-scenario benchmark confusion matrix and detection quality metrics.
  - Preview standard advisory response playbooks.
- **Forbidden Actions**:
  - Assigning alerts or modifying lifecycle statuses.
  - Creating new investigation cases or appending analyst notes.
  - Registering telemetry sources or ingesting custom files.
  - All mutating requests return `HTTP 403 Forbidden`.

### 2. `UserRole.ANALYST` (Authorized SOC Analyst)
- **Privileges**: Operational Case Management & Triage.
- **Allowed Actions**:
  - All Public Visitor capabilities.
  - Assigning alerts (`PATCH /api/v1/alerts/{id}/assign`).
  - Triaging and updating alert lifecycle status (`PATCH /api/v1/alerts/{id}/status`).
  - Escalating alerts to new investigation cases (`POST /api/v1/cases`).
  - Appending chronological investigation notes (`POST /api/v1/cases/{id}/notes`).
  - Simulating advisory SOP response playbooks (`POST /api/v1/playbooks/{id}/simulate`).
  - Ingesting documented synthetic sample presets (`POST /api/v1/sources/{id}/ingest`).

### 3. `UserRole.ADMIN` (System Administrator)
- **Privileges**: Telemetry Pipeline & Engine Management.
- **Allowed Actions**:
  - All Analyst capabilities.
  - Registering new telemetry ingestion sources (`POST /api/v1/sources`).
  - Reconfiguring detection rulepack thresholds.

---

## 4. Database Encapsulation & Information Leakage Prevention

1. **Zero Client-Side Database Access**:
   - The browser runtime (React / TypeScript / Vite) contains **zero direct SQLite dependencies**, SQL drivers, or file-handle access.
   - All persistence occurs exclusively through parameterized SQL within Python's `traceproof.storage.repository.EventRepository`.

2. **Sanitized Public Telemetry**:
   - Internal filesystem paths (e.g. `C:\...\traceproof.db`) and raw server directory structures are **prohibited from public API responses and UI headers**.
   - The platform header displays only real API connectivity health and verified application state.
