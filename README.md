# TraceProof

[![TraceProof CI](https://github.com/omawachat07/Traceproof/actions/workflows/ci.yml/badge.svg)](https://github.com/omawachat07/Traceproof/actions/workflows/ci.yml)

TraceProof: 12 Windows detection rules mapped to MITRE ATT&CK, with 283 automated tests and a self-authored regression dataset. Atomic Red Team validation is pending.

TraceProof is a local-first cybersecurity detection engineering and host monitoring platform that ingests Windows Event Log telemetry, normalizes raw event streams into standardized schemas, evaluates modular MITRE ATT&CK-mapped detection rules, and provides an operational triage interface for alert triage, case management, and incident investigation backed by SQLite and FastAPI.

---

## 1. System Architecture

```mermaid
flowchart TD
    subgraph Host_Telemetry["Host Telemetry Sources"]
        WIN_SEC["Windows Security Log\n(4624, 4625, 4688, 4720, 4732, 4698, 1102, 4719, 4672)"]
        WIN_SYS["Windows System Log\n(7045, 104)"]
        WIN_PS["PowerShell Operational Log\n(400, 4104)"]
        SYNTH["Synthetic Telemetry Feeds\n(JSON / JSONL)"]
    end

    subgraph Collection_Pipeline["Collector & Normalization Engine"]
        COLL["traceproof.collector\n(Resumable Watermarks, Least-Privilege Diagnostic Probes)"]
        NORM["traceproof.normalizer\n(WindowsEventNormalizer, UTC Timestamps, Null-Preservation)"]
    end

    subgraph Storage_Tier["Relational Storage (SQLite)"]
        DB_EVENTS[("events\n(Idempotent Deduplication)")]
        DB_ALERTS[("alerts & alert_history\n(Fingerprint Tracking)")]
        DB_CASES[("cases & case_notes")]
        DB_WM[("collector_watermarks")]
    end

    subgraph Detection_Tier["Detection Engineering Engine"]
        ENGINE["traceproof.detections.DetectionEngine"]
        RULES["12 MITRE ATT&CK Rules\n(AUTH, PROC, USER, GRP, TASK, SVC, LOG, POL, PRIV)"]
    end

    subgraph Operational_Interface["SOC Triage & Operations"]
        API["FastAPI REST API\n(Bound to 127.0.0.1, Scrypt Auth, Rate Limiting)"]
        UI["React 19 + TypeScript + Vite SPA\n(Alert Queue, Forensic Timeline, Case Notes, Playbooks)"]
    end

    WIN_SEC --> COLL
    WIN_SYS --> COLL
    WIN_PS --> COLL
    SYNTH --> NORM
    COLL --> NORM
    NORM --> DB_EVENTS
    COLL --> DB_WM

    DB_EVENTS --> ENGINE
    RULES --> ENGINE
    ENGINE --> DB_ALERTS

    DB_ALERTS --> API
    DB_CASES --> API
    API --> UI
```

---

## 2. Screenshots

- **Triage Dashboard**:
  ![Triage Dashboard](docs/images/dashboard.png)
- **Alert and Timeline View**:
  ![Alert and Timeline View](docs/images/alert-timeline.png)
- **Alert-to-Report Flow**:
  ![Alert-to-Report Flow](docs/images/report.png)

---

## 3. Demo

![TraceProof End-to-End Walkthrough](docs/images/demo.gif)

The walkthrough GIF illustrates the end-to-end analyst workflow: authenticating into the web console, triaging MITRE ATT&CK alerts on the timeline, and exporting an investigation report.

---

## 4. Detection Engineering & Verification

TraceProof maintains a detection rule catalog mapped to the MITRE ATT&CK Enterprise Matrix, with unit tests covering threshold boundaries, self-authored regression datasets, and Sigma cross-compilation:

- **[Coverage Matrix](docs/COVERAGE_MATRIX.md)**: Full mapping of all 12 detection rules (status: `unit-tested`, Atomic Red Team validation `PENDING`), ATT&CK techniques, unit test files, and known telemetry limitations.
- **[Evaluation Report](docs/EVALUATION.md)**: Empirical evaluation against regression scenarios (`tests/datasets/scenarios.json contains 24 self-authored scenarios (12 malicious, 12 benign) written alongside the rules. It is a regression dataset, not a measure of real-world accuracy.`). Raw counts: 12/12 TP, 0 FP, 0 FN, 12/12 TN across 24 scenarios tested.
- **[Held-Out Evaluation](docs/EVALUATION_HELDOUT.md)**: Evaluation on 12 held-out scenarios (`tests/datasets/heldout_scenarios.json`) written from ATT&CK technique descriptions without reading detection code. Raw counts: 6/6 TP, 0 FP, 0 FN, 6/6 TN across 12 scenarios tested.
- **[Limitations & Trade-Offs](docs/LIMITATIONS.md)**: Architectural boundaries, evaluation constraints, and in-process detection trade-offs.
- **[Atomic Red Team Runbook](docs/ATOMIC_RUNBOOK.md)**: Laboratory test procedures and cleanup commands for reproducing detections in isolated virtual machines (validation execution is PENDING for every rule).
- **[Baseline Verification Report](docs/VERIFICATION.md)**: Codebase audit, exact test execution commands, and Windows Security channel permission probe results.
- **[Sigma Rule Specifications](rules/sigma/)**: Vendor-neutral Sigma YAML rules and their converted Splunk SPL, Microsoft Sentinel KQL, and Elastic Query syntax in `rules/converted/`.

---

## 5. Local Installation & Execution

### 5.1 Prerequisites
- **Operating System**: Windows 10/11 or Windows Server 2019+ (for live event log collection); Linux supported for synthetic detection evaluation.
- **Python**: Version 3.11, 3.12, or 3.14.
- **Node.js**: Version 20+ and npm.

### 5.2 Backend Setup
1. Clone the repository and navigate to the project directory:
   ```powershell
   git clone https://github.com/omawachat07/traceproof.git
   cd traceproof
   ```

2. Create a virtual environment and install backend dependencies:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

3. Launch the FastAPI backend server (bound locally to `127.0.0.1:8000`):
   ```powershell
   python -m uvicorn traceproof.api.app:create_app --factory --host 127.0.0.1 --port 8000
   ```

### 5.3 Frontend Setup
In a separate terminal, install dependencies and launch the development server:
```powershell
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` in a web browser to access the dashboard.

### 5.4 Configured Credentials
> **Local demo only:** The bundled `user` / `user1234` analyst account is provided for isolated local evaluation. Do not expose the default demo account or an unmodified instance to an untrusted network; use a dedicated deployment configuration and rotate demo credentials before any shared environment.

- **Standard Analyst User**:
  - Username: `user`
  - Password: `user1234`
  - Role: `analyst` (Can triage alerts, open cases, add investigative notes, and run playbooks)
- **Administrator Account Initialization**:
  TraceProof uses local scrypt hashing ($N=16384, r=8, p=1$, 16-byte salt, 64-byte key). To check or initialize administrative CLI access:
  ```powershell
  # Check status
  python -m traceproof admin status

  # Initialize or reset administrator account
  python -m traceproof admin init
  ```

---

## 6. Automated Testing & Quality Gates

The automated test suite contains 283 tests verifying account security, database persistence, collector channel permissions, detection evaluation, and Sigma export:

```powershell
# Run full pytest suite
python -m pytest

# Run detection quality evaluation script
python scripts/evaluate_rules.py --output docs/EVALUATION.md

# Compile Sigma rules to Splunk SPL, KQL, and Elastic Query DSL
python scripts/export_sigma.py --target all

# Compile frontend production bundle
cd frontend
npm run build
```

---

## 7. Limitations and Honest Assessment

1. **Windows Security Channel Permissions**:
   The native Windows `Security` event log (`EventID` 4624, 4625, 4688, etc.) is protected by the operating system and requires membership in the local `Event Log Readers` group or elevated administrative rights. TraceProof deliberately runs un-elevated as a standard local process. When read access is restricted, the collector reports channel status as `PERMISSION_DENIED`, does not crash, does not fabricate synthetic events, and continues normal monitoring for accessible channels (`System`, `Windows PowerShell`, `Microsoft-Windows-PowerShell/Operational`).

2. **Telemetry Gaps & Tradecraft Blind Spots**:
   TraceProof operates as a log-based security monitoring tool relying on native Windows Event Logs (`wevtutil` / `winevt`). It cannot detect:
   - Direct in-memory code injection (reflective DLL loading, process hollowing) without Sysmon or EDR memory inspection.
   - Kernel rootkits or driver-level hook bypassing.
   - Command-line obfuscation across unmonitored script hosts or custom interpreters without full ScriptBlock logging enabled.
   - Lateral movement utilizing valid credentials when source IP addresses are unpopulated (e.g. local interactive logons).

3. **Storage & Ingestion Scalability**:
   The primary persistence engine is SQLite (`WAL` mode). This architecture is optimized for single-host forensic workstations, developer testing, and small lab environments. It is not designed for distributed enterprise multi-host streaming or multi-terabyte log retention.

4. **In-Process Detection Engine**:
   Detection rules are evaluated in-process using Python data structures. While this provides explainability, transparent testing, and offline reproducibility, it does not replace distributed SIEM stream processors. For enterprise scale, use `scripts/export_sigma.py` to compile TraceProof rules into native Splunk SPL, Microsoft Sentinel KQL, or Elastic Query syntax.
