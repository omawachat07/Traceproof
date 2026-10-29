# TraceProof Atomic Red Team Validation Runbook

**Document Version**: 1.0.0  
**Target Environment**: Isolated Windows 11 / Windows Server 2022 Sandbox VM  
**Style**: First-person neutral  
**Status**: Experimental / Lab Validation Specification  

> [!CAUTION]
> **Safety Guardrail**: Do **NOT** execute offensive atomic tradecraft commands on developer host workstations or production infrastructure. All tests described in this runbook must be conducted exclusively inside dedicated, network-isolated virtualization sandboxes equipped with point-in-time snapshot reversions.

---

## 1. Lab Environment Prerequisites

Prior to running simulated tradecraft, ensure the test virtual machine has enabled the requisite Windows Advanced Audit Policies via `secpol.msc` or Local Group Policy (`gpedit.msc`):

| Policy Subcategory | Path | Required Audit Setting |
| :--- | :--- | :--- |
| **Logon** | Advanced Audit -> Logon/Logoff -> Audit Logon | Success and Failure (Event 4624, 4625) |
| **Special Logon** | Advanced Audit -> Logon/Logoff -> Audit Special Logon | Success (Event 4672) |
| **Process Creation** | Advanced Audit -> Detailed Tracking -> Audit Process Creation | Success (Event 4688) |
| **Command Line in 4688** | Admin Templates -> System -> Audit Process Creation | Enabled ("Include command line in process creation events") |
| **User Account Management** | Advanced Audit -> Account Management -> Audit User Account Management | Success (Event 4720) |
| **Security Group Management** | Advanced Audit -> Account Management -> Audit Security Group Management | Success (Event 4732, 4728) |
| **Audit Policy Change** | Advanced Audit -> Policy Change -> Audit Audit Policy Change | Success (Event 4719) |
| **Scheduled Tasks** | Advanced Audit -> Object Access -> Audit Other Object Access Events | Success (Event 4698) |
| **System Events** | Advanced Audit -> System -> Audit Security State Change | Success (Event 1102, 104) |

---

## 2. Atomic Validation Matrix (Execution Status)

All results are documented truthfully as **`PENDING`** until an authorized operator conducts the procedure in an isolated validation lab.

| Target Rule ID | ATT&CK Technique | Atomic Test ID | Execution Status | Detection Status | Telemetry Verified |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `AUTH-001` | T1110.001 | T1110.001-1 | **PENDING** | **PENDING** | Event 4625, 4624 |
| `AUTH-002` | T1110.003 | T1110.003-1 | **PENDING** | **PENDING** | Event 4625 |
| `AUTH-003` | T1110.001 | T1110.001-2 | **PENDING** | **PENDING** | Event 4625 |
| `PROC-001` | T1059.001 | T1059.001-1 | **PENDING** | **PENDING** | Event 4688 / 4104 |
| `USER-001` | T1136.001 | T1136.001-1 | **PENDING** | **PENDING** | Event 4720 |
| `GRP-001` | T1098 | T1098-1 | **PENDING** | **PENDING** | Event 4732 / 4728 |
| `TASK-001` | T1053.005 | T1053.005-1 | **PENDING** | **PENDING** | Event 4698 |
| `SVC-001` | T1543.003 | T1543.003-1 | **PENDING** | **PENDING** | System Event 7045 |
| `LOG-001` | T1070.001 | T1070.001-1 | **PENDING** | **PENDING** | Event 1102 / 104 |
| `POL-001` | T1562.002 | T1562.002-1 | **PENDING** | **PENDING** | Event 4719 |
| `PRIV-001` | T1078.002 | T1078.002-1 | **PENDING** | **PENDING** | Event 4672 |
| `PROC-002` | T1059 | T1059-2 | **PENDING** | **PENDING** | Event 4688 |

---

## 3. Atomic Test Execution and Cleanup Procedures

### 3.1 AUTH-001: Suspicious Authentication Sequence (T1110.001)
- **Atomic Test ID**: `T1110.001-1`
- **Description**: Password Guessing Burst followed by valid logon.
- **Execution Command**:
  ```powershell
  1..5 | ForEach-Object {
      net use \\127.0.0.1\IPC$ /user:LabUser wrongpass$_ 2>$null
  }
  net use \\127.0.0.1\IPC$ /user:LabUser CorrectPassword123!
  ```
- **Cleanup Command**:
  ```powershell
  net use \\127.0.0.1\IPC$ /delete /y 2>$null
  ```
- **Expected Telemetry**: Event IDs `4625` (x5) and `4624` (x1).
- **Extracted Fields**: `TargetUserName`, `IpAddress`, `LogonType`, `Status`.

---

### 3.2 AUTH-002: Password Spraying (T1110.003)
- **Atomic Test ID**: `T1110.003-1`
- **Description**: Single-source horizontal password spraying against 5+ distinct user accounts.
- **Execution Command**:
  ```powershell
  $users = @("test_usr1","test_usr2","test_usr3","test_usr4","test_usr5","test_usr6")
  foreach ($u in $users) {
      net use \\127.0.0.1\IPC$ /user:$u Spring2026! 2>$null
  }
  ```
- **Cleanup Command**:
  ```powershell
  net use * /delete /y 2>$null
  ```
- **Expected Telemetry**: Event ID `4625` across >= 5 distinct `TargetUserName` values from the same IP.
- **Extracted Fields**: `TargetUserName`, `IpAddress`, `Status`.

---

### 3.3 AUTH-003: Distributed Authentication (T1110.001)
- **Atomic Test ID**: `T1110.001-2`
- **Description**: Multi-source authentication failures targeting a single critical user.
- **Lab Simulation**:
  Requires multi-homed interfaces or test harness replaying NTLM logon requests across 3 distinct source IP addresses within 300 seconds.
- **Expected Telemetry**: Event ID `4625` with >= 3 distinct `IpAddress` values targeting the same `TargetUserName`.

---

### 3.4 PROC-001: Suspicious Command-Line Execution (T1059.001)
- **Atomic Test ID**: `T1059.001-1`
- **Description**: Base64 encoded PowerShell command execution.
- **Execution Command**:
  ```powershell
  powershell.exe -NoP -w hidden -encodedcommand VwByAGkAdABlAC0ASABvAHMAdAAgACIAVAByAGEAYwBlAFAAcgBvAG8AZgAgAFYAYQBsAGkAZABhAHQAaQBvAG4AIgA=
  ```
- **Cleanup Command**: None required (stateless execution).
- **Expected Telemetry**: Event ID `4688` (Security) or Event ID `4104` (PowerShell Operational).
- **Extracted Fields**: `CommandLine`, `ProcessName`, `ParentProcessName`.

---

### 3.5 USER-001: Local User Account Created (T1136.001)
- **Atomic Test ID**: `T1136.001-1`
- **Description**: Creation of local backdoor user account via administrative shell.
- **Execution Command**:
  ```powershell
  net user TraceProofAuditUser P@ssw0rd2026! /add /comment:"Atomic Test Account"
  ```
- **Cleanup Command**:
  ```powershell
  net user TraceProofAuditUser /delete
  ```
- **Expected Telemetry**: Event ID `4720`.
- **Extracted Fields**: `TargetUserName`, `SubjectUserName`, `TargetSid`.

---

### 3.6 GRP-001: User Added to Privileged Group (T1098)
- **Atomic Test ID**: `T1098-1`
- **Description**: Elevating local account to local Administrators security group.
- **Execution Command**:
  ```powershell
  net localgroup Administrators TraceProofAuditUser /add
  ```
- **Cleanup Command**:
  ```powershell
  net localgroup Administrators TraceProofAuditUser /delete 2>$null
  ```
- **Expected Telemetry**: Event ID `4732`.
- **Extracted Fields**: `TargetUserName` (group name), `MemberName` (member account), `SubjectUserName`.

---

### 3.7 TASK-001: Scheduled Task Persistence (T1053.005)
- **Atomic Test ID**: `T1053.005-1`
- **Description**: Scheduled task creation invoking encoded script interpreter.
- **Execution Command**:
  ```powershell
  schtasks /create /tn "TraceProofPersistenceTest" /tr "powershell.exe -enc dGVzdA==" /sc hourly /f
  ```
- **Cleanup Command**:
  ```powershell
  schtasks /delete /tn "TraceProofPersistenceTest" /f
  ```
- **Expected Telemetry**: Event ID `4698`.
- **Extracted Fields**: `TaskName`, `TaskContent` / `command_line`.

---

### 3.8 SVC-001: Suspicious Windows Service Installed (T1543.003)
- **Atomic Test ID**: `T1543.003-1`
- **Description**: Service registration pointing to binary in temporary directory.
- **Execution Command**:
  ```powershell
  sc.exe create "TraceProofTestSvc" binpath= "C:\Windows\Temp\test_service.exe" start= demand
  ```
- **Cleanup Command**:
  ```powershell
  sc.exe delete "TraceProofTestSvc"
  ```
- **Expected Telemetry**: Windows System Event ID `7045`.
- **Extracted Fields**: `ServiceName`, `ImagePath`.

---

### 3.9 LOG-001: Windows Event Log Cleared (T1070.001)
- **Atomic Test ID**: `T1070.001-1`
- **Description**: Clearing security event log via native `wevtutil`.
- **Execution Command**:
  ```powershell
  wevtutil cl Security
  ```
- **Cleanup Command**:
  Restart event collector to re-establish channel watermarks and baseline record IDs.
- **Expected Telemetry**: Event ID `1102` (Security) or Event ID `104` (System).
- **Extracted Fields**: `Channel`, `SubjectUserName`.

---

### 3.10 POL-001: Audit Policy Modification (T1562.002)
- **Atomic Test ID**: `T1562.002-1`
- **Description**: Disabling user account management auditing.
- **Execution Command**:
  ```powershell
  auditpol /set /subcategory:"User Account Management" /success:disable /failure:disable
  ```
- **Cleanup Command**:
  ```powershell
  auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
  ```
- **Expected Telemetry**: Event ID `4719`.
- **Extracted Fields**: `CategoryId`, `SubcategoryId`, `AuditPolicyChanges`, `SubjectUserName`.

---

### 3.11 PRIV-001: Special Privileges Assigned (T1078.002)
- **Atomic Test ID**: `T1078.002-1`
- **Description**: Interactive administrative logon assigning sensitive token privileges (SeDebugPrivilege).
- **Execution Command**:
  Authenticate as member of local `Administrators` via interactive runas or logon session.
- **Cleanup Command**: Close elevated token session.
- **Expected Telemetry**: Event ID `4672`.
- **Extracted Fields**: `SubjectUserName`, `PrivilegeList`.

---

### 3.12 PROC-002: Process Lineage Spawned from Office (T1059)
- **Atomic Test ID**: `T1059-2`
- **Description**: Parent process spoofing or simulation of script host invoking cmd.exe.
- **Execution Command**:
  ```powershell
  # Lab simulation using mshta or wscript
  mshta.exe vbscript:CreateObject("WScript.Shell").Run("cmd.exe /c whoami",0,true)(window.close)
  ```
- **Cleanup Command**: None required.
- **Expected Telemetry**: Event ID `4688`.
- **Extracted Fields**: `ParentProcessName`, `NewProcessName`, `CommandLine`.

---

## 4. Telemetry Export & Ingestion Workflow

Following test execution in the isolated VM, export the logs and evaluate them using TraceProof's offline importer:

### 4.1 Flat Directory Layout
Copy the exported logs and run manifest into `docs/atomic_results/` in a flat structure (no subfolders):
```text
docs/atomic_results/
├── README.md
├── manifest.template.json
├── manifest.json                           # Populated manifest
├── atomic_T1110.001-1_2026-11-02T14-00.evtx # Flat log exports
├── atomic_T1110.003-1_2026-11-02T14-05.json
└── ...
```

### 4.2 Offline Evaluation
Run the importer from the repository root:
```powershell
python scripts/import_atomic_results.py --manifest docs/atomic_results/manifest.json --log-dir docs/atomic_results/
```

### 4.3 Automated Status Enforcement
The script enforces rule status labels in code and writes the outcome to `docs/ATOMIC_RESULTS.md`:
- **Validation status**: Granted only if the imported VM log for the matching Atomic test successfully fires that rule.
- **`unit-tested`**: If an imported log was evaluated but the rule did not trigger, the status remains `unit-tested`.
- **`PENDING`**: If no test run or log file was supplied.
No detection rule code is modified by the importer.
