# Detection Engineering Evaluation Report

**Run Date**: 2026-10-29T14:07:43Z  
**Git Commit**: `7ee79a3`  
**Dataset File**: `tests/datasets/scenarios.json`  
**Total Scenarios Evaluated**: 24  
**Scenarios Passed**: 24/24  
**Scenarios Failed**: 0/24  

> [!NOTE]
> **Dataset Transparency**: `tests/datasets/scenarios.json` contains 24 self-authored scenarios (12 malicious, 12 benign) written alongside the rules. It is a regression dataset, not a measure of real-world accuracy.

---

## 1. Rule Quality & Reliability Summary Table (Raw Counts)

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

---

## 2. Labeled Scenario Execution Outcomes

| Scenario ID | Name | Label | Expected | Actual | Outcome |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SCN-AUTH-001-MAL` | Brute Force Authentication Burst Followed by Successful Login | `malicious` | AUTH-001 | AUTH-001 | PASS |
| `SCN-AUTH-001-BEN` | Benign Occasional Password Mistype Followed by Login | `benign` | *(None / Benign)* | *(None)* | PASS |
| `SCN-AUTH-002-MAL` | Horizontal Password Spray Against 6 Accounts from Single IP | `malicious` | AUTH-002 | AUTH-002 | PASS |
| `SCN-AUTH-002-BEN` | Benign Automation Querying 2 Shared Service Accounts | `benign` | *(None / Benign)* | *(None)* | PASS |
| `SCN-AUTH-003-MAL` | Distributed Brute Force from 4 Distinct IP Addresses | `malicious` | AUTH-003 | AUTH-003 | PASS |
| `SCN-AUTH-003-BEN` | Benign Roaming Mobile Device Failures Across 2 Towers | `benign` | *(None / Benign)* | *(None)* | PASS |
| `SCN-PROC-001-MAL` | PowerShell Execution with Obfuscated Base64 Encoded Flag | `malicious` | PROC-001 | PROC-001 | PASS |
| `SCN-PROC-001-BEN` | Benign Developer PowerShell Script Invocation | `benign` | *(None / Benign)* | *(None)* | PASS |
| `SCN-USER-001-MAL` | Adversary Creates Local Backdoor Account | `malicious` | USER-001 | USER-001 | PASS |
| `SCN-USER-001-BEN` | Domain Controller Provisioning Machine Account | `benign` | *(None / Benign)* | *(None)* | PASS |
| `SCN-GRP-001-MAL` | Attacker Adds Account to Local Administrators Group | `malicious` | GRP-001 | GRP-001 | PASS |
| `SCN-GRP-001-BEN` | IT Helpdesk Adds User to Non-Privileged Team Group | `benign` | *(None / Benign)* | *(None)* | PASS |
| `SCN-TASK-001-MAL` | Scheduled Task Created Invoking Encoded PowerShell Payload | `malicious` | TASK-001 | TASK-001 | PASS |
| `SCN-TASK-001-BEN` | Windows Maintenance Hourly Defragmentation Task Created | `benign` | *(None / Benign)* | *(None)* | PASS |
| `SCN-SVC-001-MAL` | Persistence via Malicious Windows Service from Temp Path | `malicious` | SVC-001 | SVC-001 | PASS |
| `SCN-SVC-001-BEN` | Patch Tuesday Legitimate Windows Component Service Install | `benign` | *(None / Benign)* | *(None)* | PASS |
| `SCN-LOG-001-MAL` | Adversary Clears Security Event Log to Cover Tracks | `malicious` | LOG-001 | LOG-001 | PASS |
| `SCN-LOG-001-BEN` | Standard Security Logon Audit Event Without Log Clearing | `benign` | *(None / Benign)* | *(None)* | PASS |
| `SCN-POL-001-MAL` | Security Audit Policy Modified to Impair Defenses | `malicious` | POL-001 | POL-001 | PASS |
| `SCN-POL-001-BEN` | Routine Network Outbound Traffic Connection Logged | `benign` | *(None / Benign)* | *(None)* | PASS |
| `SCN-PRIV-001-MAL` | Interactive User Logon Granted SeDebugPrivilege | `malicious` | PRIV-001 | PRIV-001 | PASS |
| `SCN-PRIV-001-BEN` | Local SYSTEM Service Logon Assigned Background Privileges | `benign` | *(None / Benign)* | *(None)* | PASS |
| `SCN-PROC-002-MAL` | Word Document Macro Spawning Interactive Command Prompt | `malicious` | PROC-002 | PROC-002 | PASS |
| `SCN-PROC-002-BEN` | Legitimate User Launches Browser from Windows Explorer | `benign` | *(None / Benign)* | *(None)* | PASS |

---

## 3. Discrepancies and Misses

No misses or false positives were recorded across the evaluated dataset.

---

## 4. Evaluation Notes

- **Atomic Red Team Validation**: In progress. Live host execution results remain marked as **PENDING** until conducted in an isolated lab.
- **Evaluation Dataset Limitations**: Synthetic JSON fixtures test rule matching logic against specified schemas. Real-world adversary tradecraft may introduce novel command-line obfuscation, unmonitored script hosts, or evasive timing not captured in static regression suites.
