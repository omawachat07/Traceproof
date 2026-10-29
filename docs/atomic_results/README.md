# Atomic Red Team Log Export Specification

This directory contains log exports, manifests, and validation records generated from isolated Windows Virtual Machine (VM) test runs.

> [!CAUTION]
> **Safety Guardrail**: Attack simulations must **NEVER** be run on developer host workstations or production environments. All Atomic tests are executed exclusively inside an isolated virtualization sandbox (e.g., Hyper-V, VMware, VirtualBox) with point-in-time snapshot reversions.

---

## 1. Export Format Requirements

Logs exported from the isolated VM must capture genuine Windows Security, System, and/or Sysmon event telemetry emitted during atomic tradecraft executions.

### 1.1 Supported Export File Types
1. **Windows Event Log Binary (`.evtx`)**:
   - Native binary format exported via `wevtutil` or Event Viewer.
   - Example export command:
     ```powershell
     wevtutil epl Security "C:\AtomicLogs\atomic_T1136.001-1_2026-11-02T14-00.evtx"
     wevtutil epl System "C:\AtomicLogs\atomic_T1543.003-1_2026-11-02T14-05.evtx"
     ```
2. **Structured JSON (`.json`) or CSV (`.csv`)**:
   - Array of objects or delimited rows containing the standardized event headers and event data:
     - `EventRecordID`: Unique numeric 64-bit integer index of the record in the channel.
     - `TimeCreated`: ISO 8601 UTC timestamp string (e.g. `2026-11-02T14:00:12.345Z`).
     - `EventID`: Standard Windows event integer (e.g. `4624`, `4625`, `4688`, `4720`, `4732`, `7045`, `1102`, etc.).
     - `Computer`: Fully-qualified computer hostname.
     - `Channel`: Windows event channel name (`Security`, `System`, `Microsoft-Windows-Sysmon/Operational`, etc.).
     - `EventData`: Key-value dictionary containing event fields (e.g. `TargetUserName`, `CommandLine`, `SubjectUserName`, `PrivilegeList`, `ServiceName`, etc.).

---

## 2. Directory and File Naming Layout

TraceProof expects a **flat directory layout** inside `docs/atomic_results/`. All log exports and `manifest.json` reside directly at the top level of this directory (subfolders per test ID are not used):

```text
docs/atomic_results/
├── README.md
├── manifest.template.json
├── manifest.json                           # Active execution manifest
├── atomic_T1110.001-1_2026-11-02T14-00.evtx # Flat log exports
├── atomic_T1110.003-1_2026-11-02T14-05.json
├── atomic_T1136.001-1_2026-11-02T14-10.evtx
└── ...
```

Exported files must follow this naming convention so automated evaluation scripts can identify the target test:
```text
atomic_<AtomicTestID>_<timestamp>.<ext>
```

**Examples**:
- `atomic_T1110.001-1_2026-11-02T14-00.evtx` (AUTH-001)
- `atomic_T1110.003-1_2026-11-02T14-05.json` (AUTH-002)
- `atomic_T1136.001-1_2026-11-02T14-10.evtx` (USER-001)
- `atomic_T1098-1_2026-11-02T14-15.csv` (GRP-001)
- `atomic_T1543.003-1_2026-11-02T14-20.json` (SVC-001)

---

## 3. Run Manifest (`manifest.json`)

Before evaluating exported logs, copy `manifest.template.json` to `manifest.json` in this directory and populate the required environment metadata:

1. `operator`: Initials or identifier of the operator conducting the test.
2. `vm_os_version`: Operating system version of the isolated VM (e.g., `Windows 11 Enterprise 23H2`).
3. `windows_build`: Windows OS build number (e.g., `10.0.22631.3007`).
4. `audit_policy_settings`: Summary of active Advanced Audit Policies configured in Local Group Policy (`gpedit.msc`).
5. `sysmon_version`: Sysmon agent version if installed, or `"N/A"`.
6. `atomic_red_team_version`: Atomic Red Team / Invoke-AtomicRedTeam version.
7. `execution_timestamp`: Timestamp when the test cycle was run.
8. `runs`: Array of individual test run entries mapping `atomic_test_id`, `rule_id`, `export_file`, and execution notes.

---

## 4. Evaluation Workflow

Once exported logs and `manifest.json` are placed in this flat directory, evaluate them offline without running any attack commands:
```powershell
python scripts/import_atomic_results.py --manifest docs/atomic_results/manifest.json --log-dir docs/atomic_results/
```
The script normalizes the events through TraceProof's collector pipeline, evaluates the 12 detection rules, and identifies triggering EventRecordIDs.

Validation status is enforced strictly in code:
- **Validation status**: Reported only when an imported VM log for the matching Atomic test successfully fires that rule.
- **`unit-tested`**: If an imported log was evaluated but the rule did not fire, status stays `unit-tested`.
- **`PENDING`**: If no test run or log file was supplied.

The script writes the formal validation table to `docs/ATOMIC_RESULTS.md` without modifying detection rule source files.
