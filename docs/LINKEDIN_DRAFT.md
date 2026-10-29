# LinkedIn Post Drafts for TraceProof

This document contains pre-publication post drafts for TraceProof. All claims and numbers are bounded strictly by verified repository evidence.

---

## Option A: Pre-Lab Draft (Safe to Post Now)

*Use this draft today. It describes rule implementation, self-authored benchmark boundaries, automated test coverage, and key engineering lessons while clearly noting that Atomic Red Team validation is in progress.*

```text
I built TraceProof, an open-source Windows detection engineering and host monitoring platform. It implements 12 detection rules mapped to MITRE ATT&CK, an event normalization engine, and Sigma export for Splunk SPL, Sentinel KQL, and Elastic Query.

To test the logic, I authored a 24-scenario regression dataset (12 malicious, 12 benign) and a second set I wrote separately (12 scenarios: 6 malicious, 6 benign). On a 24-scenario regression set I wrote alongside the rules, all 24 scenarios produced the expected result. On a separate 12-scenario set I wrote afterward, all 12 produced the expected result. TraceProof also includes 283 automated tests verifying database persistence, channel permissions, and session security.

However, self-authored scenarios only test code regression—they are not a measure of real-world detection reliability. Atomic Red Team validation in an isolated Windows VM is currently in progress.

A key engineering lesson came from continuous integration: GitHub Actions CI failed on a Python 3.12 typing import error that local Python 3.14 deferred evaluation had hidden. Honest testing means bounding claims to real evidence and verifying across multi-version runtimes.

Repository: https://github.com/omawachat07/Traceproof

#DetectionEngineering #SOC #MITREATTACK
```

### Media to Attach to Option A
1. **GitHub Actions CI Status Badge**:
   `https://github.com/omawachat07/Traceproof/actions/workflows/ci.yml/badge.svg`
2. **Dashboard / Alert Timeline Screenshot**:
   `docs/images/dashboard.png` (or `docs/images/alert-timeline.png` once captured from the running app)
3. **Repository URL**:
   `https://github.com/omawachat07/Traceproof`

---

## Option B: Post-Validation Template (Post ONLY After Atomic VM Lab Runs)

*Do NOT post this draft yet. Publish this version only after Atomic Red Team tests have executed inside an isolated Windows sandbox VM, log exports have been ingested by `scripts/import_atomic_results.py`, and results are recorded in `docs/ATOMIC_RESULTS.md`.*

```text
Following up on TraceProof, my open-source Windows detection engineering project: I just concluded empirical validation testing using Atomic Red Team inside an isolated Windows virtual machine sandbox.

Rather than relying solely on self-authored test datasets, I exported native Windows Event Logs from real tradecraft executions to test our 12 MITRE ATT&CK rules against genuine operating system telemetry.

Empirical Lab Results:
- Rules Verified by Firing on VM Logs: [FILL FROM REAL RESULTS]/12
- Atomic Tests Executed: [FILL FROM REAL RESULTS]
- Telemetry Gaps and Tradecraft Misses Identified: [FILL FROM REAL RESULTS]

Key Detection Finding:
[FILL FROM REAL RESULTS: Describe one specific tradecraft evasion, telemetry gap, or policy requirement uncovered, e.g., Event 4698 requiring explicit Object Access GPO configuration or command-line flag obfuscation bypassing static string filters.]

Automated tests and offline log evaluation results are documented in the repository:
https://github.com/omawachat07/Traceproof

#DetectionEngineering #SOC #MITREATTACK
```

### Media to Attach to Option B
1. **Validation Results Table**:
   Screenshot of the empirical results table from `docs/ATOMIC_RESULTS.md`.
2. **Alert Timeline Screenshot**:
   `docs/images/alert-timeline.png` showing the triggered Atomic alert.
3. **Repository URL**:
   `https://github.com/omawachat07/Traceproof`
