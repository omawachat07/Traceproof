# Detection Engineering Held-Out Evaluation Report

**Run Date**: 2026-10-29T14:07:47Z  
**Git Commit**: `7ee79a3`  
**Dataset File**: `tests/datasets/heldout_scenarios.json`  
**Total Scenarios Evaluated**: 12  
**Scenarios Passed**: 12/12  
**Scenarios Failed**: 0/12  

> [!NOTE]
> **Held-Out Evaluation Notice**: `tests/datasets/heldout_scenarios.json` contains 12 new scenarios (6 malicious, 6 benign lookalikes) authored independently from ATT&CK technique descriptions and event-ID lists in `docs/COVERAGE_MATRIX.md` without reading existing detection rule code. Results are recorded as-is without rule tuning.

---

## 1. Rule Quality & Reliability Summary Table (Raw Counts)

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

---

## 2. Labeled Scenario Execution Outcomes

| Scenario ID | Name | Label | Expected | Actual | Outcome |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `HELD-USER-01` | Held-out: Adversary provisions interactive local user account | `malicious` | USER-001 | USER-001 | PASS |
| `HELD-GRP-01` | Held-out: Local account elevated to Administrators security group | `malicious` | GRP-001 | GRP-001 | PASS |
| `HELD-TASK-01` | Held-out: Persistence scheduled task invoking encoded PowerShell script | `malicious` | TASK-001 | TASK-001 | PASS |
| `HELD-SVC-01` | Held-out: Service installation executing payload from temp directory | `malicious` | SVC-001 | SVC-001 | PASS |
| `HELD-LOG-01` | Held-out: Security event audit log channel cleared | `malicious` | LOG-001 | LOG-001 | PASS |
| `HELD-PROC-01` | Held-out: Excel document macro spawning interactive command interpreter | `malicious` | PROC-002 | PROC-002 | PASS |
| `HELD-USER-02-BEN` | Held-out: Domain controller machine account registration | `benign` | *(None / Benign)* | *(None)* | PASS |
| `HELD-GRP-02-BEN` | Held-out: User added to non-privileged departmental security group | `benign` | *(None / Benign)* | *(None)* | PASS |
| `HELD-TASK-02-BEN` | Held-out: Legitimate Windows disk defragmenter scheduled task | `benign` | *(None / Benign)* | *(None)* | PASS |
| `HELD-SVC-02-BEN` | Held-out: Standard Windows kernel driver service registration | `benign` | *(None / Benign)* | *(None)* | PASS |
| `HELD-LOG-02-BEN` | Held-out: Routine authentication logon event without log clearing | `benign` | *(None / Benign)* | *(None)* | PASS |
| `HELD-PROC-02-BEN` | Held-out: User initiates text editor from Windows Explorer shell | `benign` | *(None / Benign)* | *(None)* | PASS |

---

## 3. Discrepancies and Misses

No misses or false positives were recorded across the evaluated dataset.

---

## 4. Evaluation Notes

- **Atomic Red Team Validation**: In progress. Live host execution results remain marked as **PENDING** until conducted in an isolated lab.
- **Evaluation Dataset Limitations**: Synthetic JSON fixtures test rule matching logic against specified schemas. Real-world adversary tradecraft may introduce novel command-line obfuscation, unmonitored script hosts, or evasive timing not captured in static regression suites.
