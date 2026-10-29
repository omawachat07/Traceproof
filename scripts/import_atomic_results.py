#!/usr/bin/env python3
"""TraceProof Atomic Red Team Results Importer and Evaluator.

Ingests offline exported Windows Event Logs (EVTX, JSON, CSV, XML) and run
manifests collected from isolated test virtual machines, normalizes telemetry
using TraceProof's normalizer, evaluates the 12 detection rules, identifies
triggering EventRecordIDs, and writes docs/ATOMIC_RESULTS.md.

SAFETY: Does NOT execute any offensive commands or simulate attack tradecraft.
"""

import argparse
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
import xml.etree.ElementTree as ET

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from traceproof.collector.normalizer import parse_event_xml_element
from traceproof.detections.engine import DetectionEngine
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent
from traceproof.parser.event_parser import normalize_timestamp, parse_event

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

RULE_TO_ATOMIC = {
    "AUTH-001": {"technique": "T1110.001", "atomic_test_id": "T1110.001-1", "name": "Suspicious Authentication Sequence"},
    "AUTH-002": {"technique": "T1110.003", "atomic_test_id": "T1110.003-1", "name": "Password Spraying Indicator"},
    "AUTH-003": {"technique": "T1110.001", "atomic_test_id": "T1110.001-2", "name": "Distributed Authentication Attempts"},
    "PROC-001": {"technique": "T1059.001", "atomic_test_id": "T1059.001-1", "name": "Suspicious Command-Line Indicator"},
    "USER-001": {"technique": "T1136.001", "atomic_test_id": "T1136.001-1", "name": "Local User Account Created"},
    "GRP-001":  {"technique": "T1098",     "atomic_test_id": "T1098-1",     "name": "User Added to Privileged Group"},
    "TASK-001": {"technique": "T1053.005", "atomic_test_id": "T1053.005-1", "name": "Scheduled Task Persistence Indicator"},
    "SVC-001":  {"technique": "T1543.003", "atomic_test_id": "T1543.003-1", "name": "Suspicious Windows Service Installed"},
    "LOG-001":  {"technique": "T1070.001", "atomic_test_id": "T1070.001-1", "name": "Windows Event Log Cleared"},
    "POL-001":  {"technique": "T1562.002", "atomic_test_id": "T1562.002-1", "name": "Windows Audit Policy Tampered"},
    "PRIV-001": {"technique": "T1078.002", "atomic_test_id": "T1078.002-1", "name": "High-Risk Privileges Assigned to Account"},
    "PROC-002": {"technique": "T1059",     "atomic_test_id": "T1059-2",     "name": "Suspicious Process Lineage Spawned from Office/Script Host"},
}

ATOMIC_TO_RULE = {v["atomic_test_id"]: (k, v["name"]) for k, v in RULE_TO_ATOMIC.items()}


def get_current_git_hash() -> str:
    """Retrieve abbreviated HEAD commit hash."""
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            timeout=3,
        )
        if res.returncode == 0:
            return res.stdout.strip()
    except Exception:
        pass
    return "UNKNOWN"


def validate_manifest(manifest_path: Path) -> Tuple[bool, List[str], Dict[str, Any]]:
    """Validate manifest file existence and required fields.
    
    Refuses to run if manifest is missing or incomplete, returning the missing field list.
    """
    errors: List[str] = []
    if not manifest_path.exists():
        return False, [f"Manifest file does not exist at: {manifest_path}"], {}

    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as ex:
        return False, [f"Failed to parse manifest JSON: {ex}"], {}

    # Check required fields
    required_str_fields = [
        ("operator", "INITIALS_OR_NAME"),
        ("vm_os_version", "Windows 11 Enterprise (or Windows Server 2022)"),
        ("windows_build", ""),
        ("atomic_red_team_version", "v3.0.0 (or git tag / module version)"),
    ]

    for field, placeholder in required_str_fields:
        val = data.get(field)
        if not val or not isinstance(val, str) or not val.strip():
            errors.append(f"'{field}' is missing or empty.")
        elif placeholder and val.strip() == placeholder:
            errors.append(f"'{field}' contains unmodified template placeholder: '{val}'.")

    # audit_policy_settings check
    audit_settings = data.get("audit_policy_settings")
    if not audit_settings or (isinstance(audit_settings, dict) and len(audit_settings) == 0):
        errors.append("'audit_policy_settings' is missing or empty.")

    # runs check
    runs = data.get("runs")
    if runs is None or not isinstance(runs, list):
        errors.append("'runs' array is missing.")

    return len(errors) == 0, errors, data


def parse_xml_events(xml_text: str) -> List[SecurityEvent]:
    """Parse XML string with <Event> elements using TraceProof normalizer."""
    events: List[SecurityEvent] = []
    # Wrap in root if multiple events without single root
    trimmed = xml_text.strip()
    if not trimmed.startswith("<Events>"):
        xml_text = f"<Events>{xml_text}</Events>"
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []

    for ev_elem in root.findall(".//e:Event", NS):
        parsed = parse_event_xml_element(ev_elem)
        if parsed is not None:
            events.append(parsed)
    return events


def parse_json_events(json_data: Any) -> List[SecurityEvent]:
    """Parse JSON array of events into normalized SecurityEvents."""
    events: List[SecurityEvent] = []
    if not isinstance(json_data, list):
        if isinstance(json_data, dict):
            json_data = [json_data]
        else:
            return []

    for item in json_data:
        if not isinstance(item, dict):
            continue

        # Check if already a normalized SecurityEvent dictionary
        if "event_type" in item and "action" in item and "status" in item and "user" in item:
            try:
                ev = parse_event(item)
                events.append(ev)
                continue
            except Exception:
                pass

        # Windows EVTX raw JSON structure
        # Fields: EventID, EventRecordID, TimeCreated, Computer, Channel, EventData
        system = item.get("System", {})
        event_id = int(item.get("EventID") or system.get("EventID") or 0)
        record_id = int(item.get("EventRecordID") or system.get("EventRecordID") or 0)
        time_created = item.get("TimeCreated") or system.get("TimeCreated", {}).get("SystemTime")
        computer = item.get("Computer") or system.get("Computer") or "localhost"
        channel = item.get("Channel") or system.get("Channel") or "Security"
        event_data = item.get("EventData", {})
        if not isinstance(event_data, dict):
            event_data = {}

        # Synthesize minimal XML element to pass through normalizer
        ev_root = ET.Element(f"{{{NS['e']}}}Event")
        sys_node = ET.SubElement(ev_root, f"{{{NS['e']}}}System")
        eid_node = ET.SubElement(sys_node, f"{{{NS['e']}}}EventID")
        eid_node.text = str(event_id)
        rec_node = ET.SubElement(sys_node, f"{{{NS['e']}}}EventRecordID")
        rec_node.text = str(record_id)
        comp_node = ET.SubElement(sys_node, f"{{{NS['e']}}}Computer")
        comp_node.text = computer
        chan_node = ET.SubElement(sys_node, f"{{{NS['e']}}}Channel")
        chan_node.text = channel
        time_node = ET.SubElement(sys_node, f"{{{NS['e']}}}TimeCreated")
        time_node.attrib["SystemTime"] = str(time_created or datetime.now(timezone.utc).isoformat())

        data_root = ET.SubElement(ev_root, f"{{{NS['e']}}}EventData")
        for k, v in event_data.items():
            d = ET.SubElement(data_root, f"{{{NS['e']}}}Data")
            d.attrib["Name"] = str(k)
            d.text = str(v)

        parsed = parse_event_xml_element(ev_root)
        if parsed is not None:
            events.append(parsed)

    return events


def parse_csv_events(csv_path: Path) -> List[SecurityEvent]:
    """Parse CSV export of events into normalized SecurityEvents."""
    events: List[SecurityEvent] = []
    try:
        with open(csv_path, "r", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            for row in reader:
                event_id = int(row.get("EventID") or row.get("event_id") or 0)
                record_id = int(row.get("EventRecordID") or row.get("record_id") or 0)
                time_created = row.get("TimeCreated") or row.get("timestamp") or datetime.now(timezone.utc).isoformat()
                computer = row.get("Computer") or row.get("computer") or "localhost"
                channel = row.get("Channel") or row.get("channel") or "Security"

                # Extract remaining columns as EventData
                event_data: Dict[str, str] = {}
                for k, v in row.items():
                    if k not in ("EventID", "event_id", "EventRecordID", "record_id", "TimeCreated", "timestamp", "Computer", "computer", "Channel", "channel"):
                        event_data[k] = v or ""

                ev_root = ET.Element(f"{{{NS['e']}}}Event")
                sys_node = ET.SubElement(ev_root, f"{{{NS['e']}}}System")
                eid_node = ET.SubElement(sys_node, f"{{{NS['e']}}}EventID")
                eid_node.text = str(event_id)
                rec_node = ET.SubElement(sys_node, f"{{{NS['e']}}}EventRecordID")
                rec_node.text = str(record_id)
                comp_node = ET.SubElement(sys_node, f"{{{NS['e']}}}Computer")
                comp_node.text = computer
                chan_node = ET.SubElement(sys_node, f"{{{NS['e']}}}Channel")
                chan_node.text = channel
                time_node = ET.SubElement(sys_node, f"{{{NS['e']}}}TimeCreated")
                time_node.attrib["SystemTime"] = str(time_created)

                data_root = ET.SubElement(ev_root, f"{{{NS['e']}}}EventData")
                for k, v in event_data.items():
                    d = ET.SubElement(data_root, f"{{{NS['e']}}}Data")
                    d.attrib["Name"] = str(k)
                    d.text = str(v)

                parsed = parse_event_xml_element(ev_root)
                if parsed is not None:
                    events.append(parsed)
    except Exception:
        pass
    return events


def load_log_file(file_path: Path) -> List[SecurityEvent]:
    """Inspect and load log file based on extension (EVTX, JSON, CSV, XML)."""
    suffix = file_path.suffix.lower()

    if suffix == ".evtx":
        # Check if wevtutil is available on Windows to export to XML
        try:
            res = subprocess.run(
                ["wevtutil", "qe", str(file_path), "/lf:true", "/f:XML"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if res.returncode == 0 and res.stdout.strip():
                return parse_xml_events(res.stdout)
        except Exception:
            pass
        return []

    if suffix in (".xml", ".txt"):
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
            return parse_xml_events(content)
        except Exception:
            return []

    if suffix == ".json":
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return parse_json_events(data)
        except Exception:
            return []

    if suffix == ".csv":
        return parse_csv_events(file_path)

    return []


def extract_record_ids_from_alert(alert: Alert, events: Sequence[SecurityEvent]) -> List[int]:
    """Identify EventRecordIDs corresponding to the alert."""
    record_ids: Set[int] = set()
    event_id_set = set(alert.supporting_event_ids)

    for ev in events:
        if ev.event_id in event_id_set:
            rec_id = ev.details.get("record_id")
            if rec_id is not None:
                try:
                    record_ids.add(int(rec_id))
                except (ValueError, TypeError):
                    pass
            else:
                # Try parsing from standard win-<computer>-<channel>-<rec_id> format
                parts = ev.event_id.split("-")
                if len(parts) >= 4 and parts[-1].isdigit():
                    record_ids.add(int(parts[-1]))

    return sorted(list(record_ids))


def evaluate_atomic_runs(
    manifest_data: Dict[str, Any],
    log_dir: Path,
) -> List[Dict[str, Any]]:
    """Evaluate all atomic runs declared in manifest against logs in log_dir."""
    engine = DetectionEngine()
    results: List[Dict[str, Any]] = []

    # Map manifest runs by atomic_test_id
    runs_by_test: Dict[str, Dict[str, Any]] = {}
    for r in manifest_data.get("runs", []):
        t_id = r.get("atomic_test_id")
        if t_id:
            runs_by_test[t_id] = r

    # Process all 12 rules deterministically
    for rule_id, meta in RULE_TO_ATOMIC.items():
        atomic_id = meta["atomic_test_id"]
        rule_name = meta["name"]
        run_info = runs_by_test.get(atomic_id)

        if run_info is None:
            results.append({
                "rule_id": rule_id,
                "atomic_test": atomic_id,
                "rule_name": rule_name,
                "expected_fire": "YES",
                "actually_fired": "PENDING",
                "triggering_event_record_ids": "None (No run in manifest)",
                "status": "PENDING",
                "notes": "No test execution recorded in manifest.",
            })
            continue

        export_filename = run_info.get("export_file", "")
        export_file_path = log_dir / export_filename if export_filename else None

        if not export_file_path or not export_file_path.exists():
            results.append({
                "rule_id": rule_id,
                "atomic_test": atomic_id,
                "rule_name": rule_name,
                "expected_fire": "YES",
                "actually_fired": "PENDING",
                "triggering_event_record_ids": f"Pending ({export_filename or 'No file specified'})",
                "status": "PENDING",
                "notes": f"Log export file '{export_filename}' not found in {log_dir.name}.",
            })
            continue

        # Load and normalize events
        events = load_log_file(export_file_path)
        if not events:
            results.append({
                "rule_id": rule_id,
                "atomic_test": atomic_id,
                "rule_name": rule_name,
                "expected_fire": "YES",
                "actually_fired": "NO",
                "triggering_event_record_ids": "None (0 events normalized)",
                "status": "unit-tested",
                "notes": f"File '{export_filename}' contained 0 parseable events; status remains unit-tested.",
            })
            continue

        # Run detection engine
        alerts = engine.evaluate(events)
        fired_rule_ids = {a.rule_id for a in alerts}

        if rule_id in fired_rule_ids:
            # Find alerts matching rule_id
            matching_alerts = [a for a in alerts if a.rule_id == rule_id]
            all_rec_ids: Set[int] = set()
            for al in matching_alerts:
                all_rec_ids.update(extract_record_ids_from_alert(al, events))

            rec_id_str = ", ".join(str(i) for i in sorted(list(all_rec_ids))) if all_rec_ids else "Extracted from event stream"
            results.append({
                "rule_id": rule_id,
                "atomic_test": atomic_id,
                "rule_name": rule_name,
                "expected_fire": "YES",
                "actually_fired": "YES",
                "triggering_event_record_ids": rec_id_str,
                "status": "validated",
                "notes": f"{len(matching_alerts)} alert(s) generated. Telemetry verified from VM.",
            })
        else:
            results.append({
                "rule_id": rule_id,
                "atomic_test": atomic_id,
                "rule_name": rule_name,
                "expected_fire": "YES",
                "actually_fired": "NO",
                "triggering_event_record_ids": "None",
                "status": "unit-tested",
                "notes": f"Rule did not trigger on imported log; status remains unit-tested. Evaluated {len(events)} events; other alerts: {sorted(list(fired_rule_ids)) or 'None'}.",
            })

    return results


def generate_atomic_results_markdown(
    manifest_data: Dict[str, Any],
    eval_results: List[Dict[str, Any]],
) -> str:
    """Generate docs/ATOMIC_RESULTS.md report."""
    git_hash = get_current_git_hash()
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")

    operator = manifest_data.get("operator", "UNKNOWN")
    vm_os = manifest_data.get("vm_os_version", "UNKNOWN")
    build = manifest_data.get("windows_build", "UNKNOWN")
    sysmon = manifest_data.get("sysmon_version", "N/A")
    art_ver = manifest_data.get("atomic_red_team_version", "UNKNOWN")
    exec_ts = manifest_data.get("execution_timestamp", "UNKNOWN")
    audit_settings = manifest_data.get("audit_policy_settings", {})

    passed = sum(1 for r in eval_results if r["status"] == "validated")
    pending = sum(1 for r in eval_results if r["status"] == "PENDING")
    unit_tested = sum(1 for r in eval_results if r["status"] == "unit-tested")

    lines = [
        "# TraceProof Atomic Red Team Empirical Validation Results",
        "",
        f"**Evaluation Date**: {now_utc}  ",
        f"**Git Commit**: `{git_hash}`  ",
        f"**Test Operator**: `{operator}`  ",
        f"**Isolated VM OS**: {vm_os} (Build {build})  ",
        f"**Sysmon Version**: {sysmon}  ",
        f"**Atomic Red Team Version**: {art_ver}  ",
        f"**Execution Timestamp**: {exec_ts}  ",
        "",
        "> [!NOTE]",
        "> **Empirical Validation Guardrail**: Detections are labeled **validated** only when genuine event telemetry exported from an isolated test VM causes the corresponding rule to trigger. When an imported log does not trigger the rule, status remains **unit-tested**. Un-executed tests remain **PENDING**.",
        "",
        "---",
        "",
        "## 1. Summary Overview",
        "",
        f"- **Total Rules Monitored**: 12",
        f"- **Rules Validated (Empirical VM Log Evidence)**: {passed}/12",
        f"- **Rules Remaining Unit-Tested (Missed or Inconclusive)**: {unit_tested}/12",
        f"- **Rules Pending VM Logs**: {pending}/12",
        "",
        "---",
        "",
        "## 2. Validation Results Table",
        "",
        "| Rule ID | Atomic Test | Status | Expected Fire | Actually Fired | Triggering EventRecordIDs | Notes |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    for r in eval_results:
        rec_ids = r["triggering_event_record_ids"]
        lines.append(
            f"| `{r['rule_id']}` | `{r['atomic_test']}` | **{r['status']}** | {r['expected_fire']} | **{r['actually_fired']}** | {rec_ids} | {r['notes']} |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 3. Active Audit Policy Settings in VM",
        "",
        "```json",
        json.dumps(audit_settings, indent=2),
        "```",
        "",
    ])

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="TraceProof Atomic Red Team Log Importer and Detection Evaluator (No Attack Execution). Ingests exported logs and manifest from a flat directory layout."
    )
    parser.add_argument(
        "--manifest",
        type=str,
        default="docs/atomic_results/manifest.json",
        help="Path to atomic run manifest JSON (default: docs/atomic_results/manifest.json in flat results directory)",
    )
    parser.add_argument(
        "--log-dir",
        type=str,
        default="docs/atomic_results",
        help="Path to flat directory containing exported log files and manifest (default: docs/atomic_results)",
    )
    parser.add_argument(
        "--output",
        type=str,
        default="docs/ATOMIC_RESULTS.md",
        help="Path to output markdown report (default: docs/ATOMIC_RESULTS.md)",
    )
    args = parser.parse_args()

    manifest_path = Path(args.manifest)
    log_dir = Path(args.log_dir)
    output_path = Path(args.output)

    # Safety check: Manifest must exist and be valid
    is_valid, errors, manifest_data = validate_manifest(manifest_path)
    if not is_valid:
        print("[-] Error: Manifest validation failed. The script refuses to run with a missing or incomplete manifest.")
        print("    Please correct the following issue(s):")
        for err in errors:
            print(f"    - {err}")
        sys.exit(1)

    print(f"[+] Loaded valid manifest from: {manifest_path}")
    print(f"[+] Operator: {manifest_data.get('operator')}")
    print(f"[+] VM Environment: {manifest_data.get('vm_os_version')} (Build {manifest_data.get('windows_build')})")
    print(f"[+] Scanning log directory: {log_dir}")

    results = evaluate_atomic_runs(manifest_data, log_dir)

    # Print summary to terminal
    print("\n[+] Evaluation Summary:")
    for r in results:
        status_symbol = "[+]" if r["status"] == "validated" else ("[?]" if r["status"] == "PENDING" else "[-]")
        print(f"    {status_symbol} {r['rule_id']} ({r['atomic_test']}): Status = {r['status']} | Fired = {r['actually_fired']} | Records: {r['triggering_event_record_ids']}")

    # Write markdown
    md_content = generate_atomic_results_markdown(manifest_data, results)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(md_content)

    print(f"\n[+] Wrote results report to: {output_path}")


if __name__ == "__main__":
    main()
