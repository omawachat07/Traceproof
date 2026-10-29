# Detection Engineering Evaluation Report

**Run Date**: 2026-10-29T13:46:22Z  
**Validation Dataset**: `tests/datasets/scenarios.json`  
**Total Scenarios Evaluated**: 24  
**Scenarios Passed**: 24 (100.0%)  
**Scenarios Failed**: 0 (0.0%)  

---

## 1. Rule Quality & Reliability Summary Table

| Rule ID | Rule Name | TP | FP | FN | TN | Precision | Recall | F1 Score | FPR | Evaluation Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `AUTH-001` | Suspicious Authentication Sequence | 1 | 0 | 0 | 23 | 100.0% | 100.0% | 100.0% | 0.0% | VALIDATED |
| `AUTH-002` | Password Spraying Indicator | 1 | 0 | 0 | 23 | 100.0% | 100.0% | 100.0% | 0.0% | VALIDATED |
| `AUTH-003` | Distributed Authentication Attempts | 1 | 0 | 0 | 23 | 100.0% | 100.0% | 100.0% | 0.0% | VALIDATED |
| `PROC-001` | Suspicious Command-Line Indicator | 1 | 0 | 0 | 23 | 100.0% | 100.0% | 100.0% | 0.0% | VALIDATED |
| `USER-001` | Local User Account Created | 1 | 0 | 0 | 23 | 100.0% | 100.0% | 100.0% | 0.0% | VALIDATED |
| `GRP-001` | User Added to Privileged Group | 1 | 0 | 0 | 23 | 100.0% | 100.0% | 100.0% | 0.0% | VALIDATED |
| `TASK-001` | Scheduled Task Persistence Indicator | 1 | 0 | 0 | 23 | 100.0% | 100.0% | 100.0% | 0.0% | VALIDATED |
| `SVC-001` | Suspicious Windows Service Installed | 1 | 0 | 0 | 23 | 100.0% | 100.0% | 100.0% | 0.0% | VALIDATED |
| `LOG-001` | Windows Event Log Cleared | 1 | 0 | 0 | 23 | 100.0% | 100.0% | 100.0% | 0.0% | VALIDATED |
| `POL-001` | Windows Audit Policy Tampered | 1 | 0 | 0 | 23 | 100.0% | 100.0% | 100.0% | 0.0% | VALIDATED |
| `PRIV-001` | High-Risk Privileges Assigned to Account | 1 | 0 | 0 | 23 | 100.0% | 100.0% | 100.0% | 0.0% | VALIDATED |
| `PROC-002` | Suspicious Process Lineage Spawned from Office/Script Host | 1 | 0 | 0 | 23 | 100.0% | 100.0% | 100.0% | 0.0% | VALIDATED |

---

## 2. Labeled Scenario Execution Outcomes

| Scenario ID | Name | Label | Expected | Actual | Result |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SCN-AUTH-001-MAL` | Brute Force Authentication Burst Followed by Successful Login | `malicious` | AUTH-001 | AUTH-001 | ✅ PASS |
| `SCN-AUTH-001-BEN` | Benign Occasional Password Mistype Followed by Login | `benign` | *(None / Benign)* | *(None)* | ✅ PASS |
| `SCN-AUTH-002-MAL` | Horizontal Password Spray Against 6 Accounts from Single IP | `malicious` | AUTH-002 | AUTH-002 | ✅ PASS |
| `SCN-AUTH-002-BEN` | Benign Automation Querying 2 Shared Service Accounts | `benign` | *(None / Benign)* | *(None)* | ✅ PASS |
| `SCN-AUTH-003-MAL` | Distributed Brute Force from 4 Distinct IP Addresses | `malicious` | AUTH-003 | AUTH-003 | ✅ PASS |
| `SCN-AUTH-003-BEN` | Benign Roaming Mobile Device Failures Across 2 Towers | `benign` | *(None / Benign)* | *(None)* | ✅ PASS |
| `SCN-PROC-001-MAL` | PowerShell Execution with Obfuscated Base64 Encoded Flag | `malicious` | PROC-001 | PROC-001 | ✅ PASS |
| `SCN-PROC-001-BEN` | Benign Developer PowerShell Script Invocation | `benign` | *(None / Benign)* | *(None)* | ✅ PASS |
| `SCN-USER-001-MAL` | Adversary Creates Local Backdoor Account | `malicious` | USER-001 | USER-001 | ✅ PASS |
| `SCN-USER-001-BEN` | Domain Controller Provisioning Machine Account | `benign` | *(None / Benign)* | *(None)* | ✅ PASS |
| `SCN-GRP-001-MAL` | Attacker Adds Account to Local Administrators Group | `malicious` | GRP-001 | GRP-001 | ✅ PASS |
| `SCN-GRP-001-BEN` | IT Helpdesk Adds User to Non-Privileged Team Group | `benign` | *(None / Benign)* | *(None)* | ✅ PASS |
| `SCN-TASK-001-MAL` | Scheduled Task Created Invoking Encoded PowerShell Payload | `malicious` | TASK-001 | TASK-001 | ✅ PASS |
| `SCN-TASK-001-BEN` | Windows Maintenance Hourly Defragmentation Task Created | `benign` | *(None / Benign)* | *(None)* | ✅ PASS |
| `SCN-SVC-001-MAL` | Persistence via Malicious Windows Service from Temp Path | `malicious` | SVC-001 | SVC-001 | ✅ PASS |
| `SCN-SVC-001-BEN` | Patch Tuesday Legitimate Windows Component Service Install | `benign` | *(None / Benign)* | *(None)* | ✅ PASS |
| `SCN-LOG-001-MAL` | Adversary Clears Security Event Log to Cover Tracks | `malicious` | LOG-001 | LOG-001 | ✅ PASS |
| `SCN-LOG-001-BEN` | Standard Security Logon Audit Event Without Log Clearing | `benign` | *(None / Benign)* | *(None)* | ✅ PASS |
| `SCN-POL-001-MAL` | Security Audit Policy Modified to Impair Defenses | `malicious` | POL-001 | POL-001 | ✅ PASS |
| `SCN-POL-001-BEN` | Routine Network Outbound Traffic Connection Logged | `benign` | *(None / Benign)* | *(None)* | ✅ PASS |
| `SCN-PRIV-001-MAL` | Interactive User Logon Granted SeDebugPrivilege | `malicious` | PRIV-001 | PRIV-001 | ✅ PASS |
| `SCN-PRIV-001-BEN` | Local SYSTEM Service Logon Assigned Background Privileges | `benign` | *(None / Benign)* | *(None)* | ✅ PASS |
| `SCN-PROC-002-MAL` | Word Document Macro Spawning Interactive Command Prompt | `malicious` | PROC-002 | PROC-002 | ✅ PASS |
| `SCN-PROC-002-BEN` | Legitimate User Launches Browser from Windows Explorer | `benign` | *(None / Benign)* | *(None)* | ✅ PASS |

---

## 3. Evaluation Methodology & Ground Truth Notes

- **Evaluation Dataset**: Each rule is validated against paired scenarios: one genuine malicious indicator sequence and at least one benign lookalike (e.g. administrator bulk tasks, patch installations, roaming IPs).
- **Zero Metric Fabrication**: All metrics reflect actual programmatic execution against `DetectionEngine`. No counts or scores are projected or estimated.
- **Status Legend**:
  - `VALIDATED`: Scenario executed with 100% precision and recall on the evaluation corpus.
  - `PENDING`: Scenario or test case has not yet executed against telemetry.
