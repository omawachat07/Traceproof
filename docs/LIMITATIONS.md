# TraceProof System Limitations and Engineering Trade-Offs

This document summarizes the core architectural boundaries, evaluation constraints, and technical trade-offs of TraceProof for technical interviews and audits.

---

## 1. Detection Rule Maturity and Validation Status

- All 12 detection rules currently hold the status of **unit-tested**, not validated.
- Full technique details and rule mappings are documented in [docs/COVERAGE_MATRIX.md](COVERAGE_MATRIX.md).
- A rule receives the **validated** label only when genuine event telemetry exported from an isolated test VM causes the rule to trigger.
- Live Atomic Red Team validation is currently marked **PENDING** for every rule until isolated lab executions are recorded.

---

## 2. Evaluation Datasets and Benchmarking Limits

- The standard regression suite in `tests/datasets/scenarios.json` consists of 24 self-authored synthetic scenarios written alongside the detection rules.
- Results from the regression suite measure code consistency rather than real-world detection accuracy.
- Full regression counts and confusion matrix metrics are recorded in [docs/EVALUATION.md](EVALUATION.md).
- The held-out benchmark in `tests/datasets/heldout_scenarios.json` tests 12 scenarios authored strictly from ATT&CK specifications without inspecting detection code.
- Held-out evaluation results and scenario definitions are documented in [docs/EVALUATION_HELDOUT.md](EVALUATION_HELDOUT.md).
- Synthetic scenarios cannot replicate production noise, complex adversary obfuscation, or host background traffic.

---

## 3. Host Telemetry and Channel Permissions

- Reading the Windows `Security` event log requires membership in the local `Event Log Readers` group or administrative elevation.
- TraceProof runs un-elevated as a standard local process to preserve least-privilege workstation hygiene.
- When read access to the `Security` channel is denied, TraceProof reports `PERMISSION_DENIED` and continues monitoring accessible channels.
- TraceProof never fabricates synthetic event records or bypasses permission boundaries when telemetry is unavailable.

---

## 4. Architecture and Scale Boundaries

- TraceProof is built as a local-first application bound to `127.0.0.1` and is not designed for public cloud hosting.
- Ingestion persistence relies on single-file SQLite in WAL mode rather than distributed log streaming clusters.
- The SQLite storage backend is optimized for single-host analysis and cannot handle multi-terabyte enterprise ingest rates.
- Detection rules execute in-process within the Python runtime rather than across distributed SIEM streaming pipelines.
- Rules can be compiled to Splunk SPL, Microsoft Sentinel KQL, and Elastic Query via `scripts/export_sigma.py` for enterprise deployments.
