# TraceProof MITRE ATT&CK Coverage Matrix

**Date**: 2026-10-29  
**Specification**: MITRE ATT&CK Enterprise Matrix (Windows)  
**Style**: First-person neutral  

---

## 1. Executive Summary & Verification Metrics

TraceProof implements detection engineering testing across the host security telemetry lifecycle. Detection coverage is divided strictly into two classifications:
- **`exists`**: The rule definition, logic, and metadata exist in the codebase.
- **`unit-tested`**: The rule has automated unit tests covering threshold boundaries and benign cases, and executes as expected against self-authored regression scenarios.

> **Dataset Transparency**: `tests/datasets/scenarios.json contains 24 self-authored scenarios (12 malicious, 12 benign) written alongside the rules. It is a regression dataset, not a measure of real-world accuracy.`
>
> **Atomic Red Team Validation**: Atomic Red Team validation = PENDING for every rule. No live Atomic execution results are claimed until real executions are conducted and recorded in `docs/ATOMIC_RUNBOOK.md`.

| Metric | Metric Count |
| :--- | :--- |
| **Total Detection Rules** | 12 |
| **Distinct ATT&CK Techniques Covered** | 9 |
| **Rules with Unit Test Coverage** | 12 (covered across automated pytest suite) |
| **Rules with Regression Scenarios** | 12 (24 paired self-authored scenarios) |
| **Rule Implementation Status** | 12 `unit-tested` / 0 `exists-only` |
| **Atomic Red Team Validation Status** | **PENDING for every rule** |

---

## 2. Comprehensive Coverage Matrix

*Note: Atomic Red Team validation = PENDING for every rule.*

| Rule ID | ATT&CK Technique | Telemetry Source | Unit Test Module | Dataset Scenarios | Atomic Validation (Status) | Status | Known Limitations & Blind Spots |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `AUTH-001` | **T1110.001** (Password Guessing) | Security Event 4625, 4624 | `tests/test_auth_sequence.py` | `SCN-AUTH-001-MAL`<br>`SCN-AUTH-001-BEN` | `T1110.001-1`<br>**PENDING** | **unit-tested** | Does not detect Kerberos pre-authentication failures (Event 4771); requires NTLM/logon Event 4625/4624. Cannot correlate if IP is unpopulated (local logons). |
| `AUTH-002` | **T1110.003** (Password Spraying) | Security Event 4625 | `tests/test_password_spray.py` | `SCN-AUTH-002-MAL`<br>`SCN-AUTH-002-BEN` | `T1110.003-1`<br>**PENDING** | **unit-tested** | Does not detect slow-and-low password sprays spaced beyond 300 seconds or distributed across rotating IP addresses. |
| `AUTH-003` | **T1110.001** (Distributed Brute Force) | Security Event 4625 | `tests/test_distributed_auth.py` | `SCN-AUTH-003-MAL`<br>`SCN-AUTH-003-BEN` | `T1110.001-2`<br>**PENDING** | **unit-tested** | Does not correlate attacks rotating usernames concurrently with IP rotation; cannot distinguish mobile roaming without external GeoIP/ASN context. |
| `PROC-001` | **T1059.001** (PowerShell) | Security 4688, PowerShell 4104 | `tests/test_suspicious_process.py` | `SCN-PROC-001-MAL`<br>`SCN-PROC-001-BEN` | `T1059.001-1`<br>**PENDING** | **unit-tested** | String matching on command-line flags can be bypassed by non-standard flag shorteners, environment variable obfuscation, or unmonitored script hosts. |
| `USER-001` | **T1136.001** (Local Account) | Security Event 4720 | `tests/test_new_rules.py` | `SCN-USER-001-MAL`<br>`SCN-USER-001-BEN` | `T1136.001-1`<br>**PENDING** | **unit-tested** | Does not differentiate between legitimate administrative provisioning and unauthorized account creation without external HR/ticketing baseline. |
| `GRP-001` | **T1098** (Account Manipulation) | Security Event 4732, 4728 | `tests/test_new_rules.py` | `SCN-GRP-001-MAL`<br>`SCN-GRP-001-BEN` | `T1098-1`<br>**PENDING** | **unit-tested** | Does not detect privilege escalation achieved through nested group memberships unless the destination group is monitored directly. |
| `TASK-001` | **T1053.005** (Scheduled Task) | Security Event 4698 | `tests/test_new_rules.py` | `SCN-TASK-001-MAL`<br>`SCN-TASK-001-BEN` | `T1053.005-1`<br>**PENDING** | **unit-tested** | Requires Windows Security Audit Policy for 'Audit Other Object Access Events' to be explicitly enabled in GPO; otherwise Event 4698 is omitted. |
| `SVC-001` | **T1543.003** (Windows Service) | System Event 7045 | `tests/test_new_rules.py` | `SCN-SVC-001-MAL`<br>`SCN-SVC-001-BEN` | `T1543.003-1`<br>**PENDING** | **unit-tested** | Legitimate software updaters and drivers frequently install services; allowlisting signed vendor binaries is necessary in production. |
| `LOG-001` | **T1070.001** (Clear Event Logs) | Security 1102, System 104 | `tests/test_new_rules.py` | `SCN-LOG-001-MAL`<br>`SCN-LOG-001-BEN` | `T1070.001-1`<br>**PENDING** | **unit-tested** | Does not capture logs cleared prior to enabling log auditing or if an attacker disables the eventlog service directly via driver tampering. |
| `POL-001` | **T1562.002** (Disable Event Logging) | Security Event 4719 | `tests/test_new_rules.py` | `SCN-POL-001-MAL`<br>`SCN-POL-001-BEN` | `T1562.002-1`<br>**PENDING** | **unit-tested** | Legitimate GPO updates can trigger Event 4719 across domain hosts during planned security policy rollouts. |
| `PRIV-001` | **T1078.002** (Domain Accounts) | Security Event 4672 | `tests/test_new_rules.py` | `SCN-PRIV-001-MAL`<br>`SCN-PRIV-001-BEN` | `T1078.002-1`<br>**PENDING** | **unit-tested** | Legitimate local administrators logging in interactively generate Event 4672; requires correlation with approved administrative schedules. |
| `PROC-002` | **T1059** (Command & Scripting) | Security Event 4688 | `tests/test_new_rules.py` | `SCN-PROC-002-MAL`<br>`SCN-PROC-002-BEN` | `T1059-2`<br>**PENDING** | **unit-tested** | Requires Windows Security Event 4688 with command-line auditing enabled via GPO; cannot observe in-memory DLL injection without EDR. |

---

## 3. Coverage by ATT&CK Tactic

```mermaid
pie title Detections by ATT&CK Tactic
    "Credential Access (3)" : 3
    "Persistence (4)" : 4
    "Execution (2)" : 2
    "Defense Evasion (2)" : 2
    "Privilege Escalation (1)" : 1
```

### 3.1 Credential Access
- `AUTH-001`: Brute-Force Authentication Sequence (T1110.001)
- `AUTH-002`: Horizontal Password Spraying (T1110.003)
- `AUTH-003`: Distributed Multi-Source Authentication Attacks (T1110.001)

### 3.2 Execution
- `PROC-001`: Obfuscated PowerShell and LOLBin Execution (T1059.001)
- `PROC-002`: Anomalous Process Lineage Spawned from Office/Script Hosts (T1059)

### 3.3 Persistence
- `USER-001`: Local User Account Provisioning (T1136.001)
- `GRP-001`: High-Privilege Security Group Modification (T1098)
- `TASK-001`: Scheduled Task Persistence (T1053.005)
- `SVC-001`: Anomalous Windows Service Installation (T1543.003)

### 3.4 Defense Evasion
- `LOG-001`: Event Log Channel Cleared (T1070.001)
- `POL-001`: Security Audit Policy Tampering (T1562.002)

### 3.5 Privilege Escalation
- `PRIV-001`: High-Risk Operating System Privileges Assigned (T1078.002)
- `GRP-001`: Promotion to Administrators / Domain Admins (T1098)
