"""Lightweight CLI for TraceProof."""

import argparse
import json
from pathlib import Path
import sys
from typing import List

from traceproof.detections.engine import DetectionEngine
from traceproof.investigation.reporting import IncidentReportGenerator
from traceproof.investigation.timeline import TimelineService
from traceproof.models.alert import Alert
from traceproof.models.case import (
    VALID_CASE_STATUSES,
    AlertNotFoundError,
    CaseError,
    CaseNotFoundError,
    EmptyNoteError,
    InvalidCaseStatusError,
)
from traceproof.models.soc import (
    VALID_ALERT_STATUSES,
    InvalidAlertStatusTransitionError,
)
from traceproof.parser.event_parser import parse_events_file
from traceproof.parser.exceptions import EventParsingError
from traceproof.soc.playbooks import PlaybookRegistry, simulate_playbook_execution
from traceproof.soc.triage import SOCTriageService
from traceproof.storage.repository import EventRepository
from traceproof.validation.reporting import (
    export_report_file,
    generate_json_report,
    generate_markdown_report,
)
from traceproof.validation.runner import ValidationRunner


def format_alert_text(alert: Alert) -> str:
    """Format an alert into a human-readable summary card."""
    lines = [
        f"{'='*78}",
        f"[ALERT] {alert.title} [{alert.severity.upper()}]",
        f"{'='*78}",
        f"  Alert ID             : {alert.alert_id}",
        f"  Rule                 : {alert.rule_id} - {alert.rule_name}",
        f"  User / Identity      : {alert.username}",
        f"  Source IP Address    : {alert.source_ip}",
        f"  Triggered Timestamp  : {alert.triggered_at.strftime('%Y-%m-%d %H:%M:%SZ')}",
    ]

    if alert.priority:
        lines.append(f"  Queue Priority       : {alert.priority} ({alert.priority_reason or 'Evaluated by policy'})")
    lines.append(f"  Lifecycle Status     : {alert.status.upper()}")
    if alert.assigned_to:
        lines.append(f"  Assigned Analyst     : {alert.assigned_to}")
    if alert.disposition_reason:
        lines.append(f"  Disposition Reason   : {alert.disposition_reason}")
    if alert.updated_at:
        lines.append(f"  Last Updated (UTC)   : {alert.updated_at.strftime('%Y-%m-%d %H:%M:%SZ')}")

    obs = alert.observed_time_window or {}
    cfg = alert.configured_thresholds or {}

    if alert.observed_failures_count > 0:
        lines.append(f"  Observed Failures    : {alert.observed_failures_count}")

    if "distinct_users_count" in obs:
        lines.append(f"  Targeted Accounts    : {obs['distinct_users_count']} distinct usernames (Threshold: >= {cfg.get('min_distinct_users', 'N/A')})")

    if "distinct_ips_count" in obs:
        lines.append(f"  Source IPs Involved  : {obs['distinct_ips_count']} distinct IPs (Threshold: >= {cfg.get('min_distinct_ips', 'N/A')})")

    if "failure_window_duration_seconds" in obs:
        lines.append(f"  Failure Duration     : {obs['failure_window_duration_seconds']}s (Threshold: {cfg.get('failure_window_seconds', 'N/A')}s)")

    if "duration_seconds" in obs:
        lines.append(f"  Window Duration      : {obs['duration_seconds']}s (Threshold: <= {cfg.get('window_seconds', 'N/A')}s)")

    if "success_delay_seconds" in obs:
        lines.append(f"  Success Delay        : {obs['success_delay_seconds']}s (Threshold: {cfg.get('success_window_seconds', 'N/A')}s)")

    if "matched_indicator" in obs:
        lines.append(f"  Matched Indicator    : '{obs['matched_indicator']}' (Field: {obs.get('matched_field', 'N/A')})")

    lines.extend([
        f"  Supporting Event IDs : {', '.join(alert.supporting_event_ids)}",
        f"",
        f"  Explanation:",
        f"    {alert.explanation}",
        f"",
        f"  Recommended Next Steps:",
        f"    {alert.recommended_action}",
        f"{'='*78}",
    ])
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Construct the command line parser."""
    parser = argparse.ArgumentParser(
        prog="traceproof",
        description="TraceProof - Cybersecurity Detection Validation & Incident Investigation Platform",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Command: parse
    parse_cmd = subparsers.add_parser("parse", help="Parse and validate a security event log file")
    parse_cmd.add_argument("file", help="Path to JSON or JSON Lines log file")
    parse_cmd.add_argument("--json", action="store_true", help="Output normalized events as JSON")

    # Command: detect
    detect_cmd = subparsers.add_parser(
        "detect",
        help="Ingest events into SQLite and run detection rules to identify threats",
    )
    detect_cmd.add_argument("file", nargs="?", default=None, help="Path to JSON security event log file")
    detect_cmd.add_argument(
        "--db",
        default="traceproof.db",
        help="Path to SQLite database file (default: traceproof.db)",
    )
    detect_cmd.add_argument(
        "--rules",
        nargs="+",
        help="Specific Rule IDs to execute (e.g. AUTH-001 AUTH-002; default: all registered rules)",
    )
    detect_cmd.add_argument(
        "--source-id",
        help="Telemetry source ID to associate with this ingestion run",
    )
    detect_cmd.add_argument(
        "--list-rules",
        action="store_true",
        help="List all available detection rules in the pack",
    )
    detect_cmd.add_argument("--json", action="store_true", help="Output alerts and summary as JSON")

    # Command: rules
    rules_cmd = subparsers.add_parser("rules", help="List and inspect available detection rules")
    rules_cmd.add_argument("--json", action="store_true", help="Output rules list as JSON")

    # Command: alert
    alert_cmd = subparsers.add_parser("alert", help="View, triage, and manage stored detection alerts")
    alert_sub = alert_cmd.add_subparsers(dest="alert_action", help="Alert actions")

    # alert list
    alert_list = alert_sub.add_parser("list", help="List stored alerts with multi-attribute filtering and sorting")
    alert_list.add_argument("--status", choices=sorted(list(VALID_ALERT_STATUSES)), help="Filter by lifecycle status")
    alert_list.add_argument("--severity", choices=["critical", "high", "medium", "low", "informational"], help="Filter by detector severity")
    alert_list.add_argument("--priority", choices=["P1", "P2", "P3", "P4"], help="Filter by queue priority")
    alert_list.add_argument("--rule", dest="rule_id", help="Filter by rule ID (e.g. AUTH-001)")
    alert_list.add_argument("--user", help="Filter by username")
    alert_list.add_argument("--source-ip", help="Filter by source IP")
    alert_list.add_argument("--assigned-to", help="Filter by assigned analyst (or 'unassigned')")
    alert_list.add_argument("--limit", type=int, help="Maximum number of alerts to return")
    alert_list.add_argument("--sort", default="triggered_at", choices=["triggered_at", "priority", "severity", "status", "created_at"], help="Sort field (default: triggered_at)")
    alert_list.add_argument("--desc", action="store_true", help="Sort in descending order")
    alert_list.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    alert_list.add_argument("--json", action="store_true", help="Output alerts as JSON")

    # alert view
    alert_view = alert_sub.add_parser("view", help="View full alert details, supporting events, and audit history")
    alert_view.add_argument("alert_id", help="Alert ID to inspect")
    alert_view.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    alert_view.add_argument("--json", action="store_true", help="Output alert details as JSON")

    # alert update-status
    alert_update = alert_sub.add_parser("update-status", help="Update alert lifecycle status following SOC state machine")
    alert_update.add_argument("alert_id", help="Target alert ID")
    alert_update.add_argument("--status", choices=sorted(list(VALID_ALERT_STATUSES)), required=True, help="New status")
    alert_update.add_argument("--reason", default="", help="Disposition reason or justification")
    alert_update.add_argument("--analyst", default="analyst", help="Analyst label")
    alert_update.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    alert_update.add_argument("--json", action="store_true", help="Output updated alert as JSON")

    # alert assign
    alert_assign = alert_sub.add_parser("assign", help="Assign alert to an analyst")
    alert_assign.add_argument("alert_id", help="Target alert ID")
    alert_assign.add_argument("--analyst", required=True, help="Analyst name to assign")
    alert_assign.add_argument("--reason", default="", help="Assignment reason or note")
    alert_assign.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    alert_assign.add_argument("--json", action="store_true", help="Output updated alert as JSON")

    # alert history
    alert_hist = alert_sub.add_parser("history", help="View chronological audit history of an alert")
    alert_hist.add_argument("alert_id", help="Target alert ID")
    alert_hist.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    alert_hist.add_argument("--json", action="store_true", help="Output alert history as JSON")

    # alert summary
    alert_sum = alert_sub.add_parser("summary", help="Display alert queue metrics by status, severity, and priority")
    alert_sum.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    alert_sum.add_argument("--json", action="store_true", help="Output summary metrics as JSON")

    # Command: sources
    sources_cmd = subparsers.add_parser("sources", help="Manage telemetry sources and inspect ingestion runs")
    sources_sub = sources_cmd.add_subparsers(dest="sources_action", help="Source actions")

    sources_list = sources_sub.add_parser("list", help="List registered telemetry sources")
    sources_list.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    sources_list.add_argument("--json", action="store_true", help="Output sources as JSON")

    sources_reg = sources_sub.add_parser("register", help="Register a telemetry source")
    sources_reg.add_argument("--id", required=True, dest="source_id", help="Unique source identifier")
    sources_reg.add_argument("--name", required=True, help="Friendly source name")
    sources_reg.add_argument("--type", default="file", choices=["file", "synthetic", "syslog", "api"], dest="source_type", help="Source type")
    sources_reg.add_argument("--format", default="json", choices=["json", "jsonl", "csv"], help="Telemetry format")
    sources_reg.add_argument("--desc", default="", help="Description")
    sources_reg.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    sources_reg.add_argument("--json", action="store_true", help="Output registered source as JSON")

    sources_runs = sources_sub.add_parser("runs", help="List recent ingestion runs and health status")
    sources_runs.add_argument("--source-id", help="Filter runs by source ID")
    sources_runs.add_argument("--limit", type=int, default=20, help="Maximum runs to display")
    sources_runs.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    sources_runs.add_argument("--json", action="store_true", help="Output runs as JSON")

    # Command: playbook
    playbook_cmd = subparsers.add_parser("playbook", help="View and simulate safe SOC response playbooks")
    playbook_sub = playbook_cmd.add_subparsers(dest="playbook_action", help="Playbook actions")

    pb_list = playbook_sub.add_parser("list", help="List available safe response playbooks")
    pb_list.add_argument("--json", action="store_true", help="Output playbooks as JSON")

    pb_preview = playbook_sub.add_parser("preview", help="Preview playbook steps, guidance, and safety rules")
    pb_preview.add_argument("playbook_id", help="Playbook ID (e.g. PB-AUTH-001, PB-PROC-001)")
    pb_preview.add_argument("--json", action="store_true", help="Output preview as JSON")

    pb_simulate = playbook_sub.add_parser("simulate", help="Execute safe response playbook simulation against an alert")
    pb_simulate.add_argument("playbook_id", help="Playbook ID to simulate")
    pb_simulate.add_argument("--alert-id", required=True, help="Alert ID to evaluate against")
    pb_simulate.add_argument("--analyst", default="analyst", help="Analyst label")
    pb_simulate.add_argument("--approve", action="store_true", help="Explicit human approval flag for simulation")
    pb_simulate.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    pb_simulate.add_argument("--json", action="store_true", help="Output simulation record as JSON")

    # Command: case
    case_cmd = subparsers.add_parser("case", help="Incident investigation case management")
    case_sub = case_cmd.add_subparsers(dest="case_action", help="Case actions")

    # case create
    case_create = case_sub.add_parser("create", help="Create a new incident investigation case")
    case_create.add_argument("--title", required=True, help="Descriptive case title")
    case_create.add_argument("--summary", default="", help="Case summary or hypothesis")
    case_create.add_argument(
        "--alert-id",
        nargs="+",
        dest="alert_ids",
        help="One or more existing alert IDs to attach",
    )
    case_create.add_argument("--analyst", default="analyst", help="Assigned analyst")
    case_create.add_argument("--severity", default="medium", help="Severity level")
    case_create.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    case_create.add_argument("--json", action="store_true", help="Output created case as JSON")

    # case list
    case_list = case_sub.add_parser("list", help="List investigation cases")
    case_list.add_argument("--status", choices=list(VALID_CASE_STATUSES), help="Filter by status")
    case_list.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    case_list.add_argument("--json", action="store_true", help="Output cases as JSON")

    # case view
    case_view = case_sub.add_parser("view", help="View detailed case information")
    case_view.add_argument("case_id", help="Case ID to inspect")
    case_view.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    case_view.add_argument("--json", action="store_true", help="Output case details as JSON")

    # case update
    case_update = case_sub.add_parser("update", help="Update case status or summary")
    case_update.add_argument("case_id", help="Case ID to update")
    case_update.add_argument(
        "--status",
        choices=list(VALID_CASE_STATUSES),
        help="New status (open, investigating, resolved, closed)",
    )
    case_update.add_argument("--summary", help="Updated case summary")
    case_update.add_argument("--title", help="Updated case title")
    case_update.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    case_update.add_argument("--json", action="store_true", help="Output updated case as JSON")

    # case attach
    case_attach = case_sub.add_parser("attach", help="Attach an alert to an existing case")
    case_attach.add_argument("case_id", help="Target case ID")
    case_attach.add_argument("alert_id", help="Alert ID to link")
    case_attach.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    case_attach.add_argument("--json", action="store_true", help="Output result as JSON")

    # case add-note
    case_note = case_sub.add_parser("add-note", help="Add an investigation note to a case")
    case_note.add_argument("case_id", help="Target case ID")
    case_note.add_argument("content", help="Analyst note text")
    case_note.add_argument("--analyst", default="analyst", help="Analyst name")
    case_note.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    case_note.add_argument("--json", action="store_true", help="Output created note as JSON")

    # case list-notes
    case_notes_list = case_sub.add_parser("list-notes", help="List all notes attached to a case")
    case_notes_list.add_argument("case_id", help="Target case ID")
    case_notes_list.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    case_notes_list.add_argument("--json", action="store_true", help="Output notes as JSON")

    # case timeline
    case_timeline = case_sub.add_parser("timeline", help="Inspect evidence-linked case timeline")
    case_timeline.add_argument("case_id", help="Case ID to inspect")
    case_timeline.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    case_timeline.add_argument("--json", action="store_true", help="Output timeline as JSON")

    # case report
    case_report = case_sub.add_parser("report", help="Generate and export incident report")
    case_report.add_argument("case_id", help="Case ID to report on")
    case_report.add_argument("--output", "-o", help="File path to save the report")
    case_report.add_argument(
        "--format",
        choices=["markdown", "json"],
        default="markdown",
        help="Report format (default: markdown)",
    )
    case_report.add_argument(
        "--overwrite",
        action="store_true",
        help="Overwrite output file if it exists",
    )
    case_report.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")

    # Command: validate
    validate_cmd = subparsers.add_parser("validate", help="Run detection validation and quality evaluation suite")
    validate_cmd.add_argument(
        "--corpus",
        default="data/validation/scenarios.json",
        help="Path to JSON scenario file or directory containing scenario files (default: data/validation/scenarios.json)",
    )
    validate_cmd.add_argument(
        "--rule",
        help="Filter validation to a specific rule ID (e.g. AUTH-001)",
    )
    validate_cmd.add_argument(
        "--export-json",
        help="File path to save the validation report in JSON format",
    )
    validate_cmd.add_argument(
        "--export-markdown",
        help="File path to save the validation report in Markdown format",
    )
    validate_cmd.add_argument(
        "--overwrite",
        action="store_true",
        help="Overwrite export files if they already exist",
    )
    validate_cmd.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Display detailed per-scenario breakdown",
    )
    validate_cmd.add_argument(
        "--json",
        action="store_true",
        help="Output validation results as raw JSON to stdout",
    )

    # Command: admin
    admin_cmd = subparsers.add_parser("admin", help="Manage local administrator credentials and lifecycle")
    admin_sub = admin_cmd.add_subparsers(dest="admin_action", help="Admin actions")

    # admin init
    admin_init = admin_sub.add_parser("init", help="Initialize local administrator account with secure password")
    admin_init.add_argument("--username", default="admin", help="Administrator username (default: admin)")
    admin_init.add_argument("--password", "-p", help="Administrator password (if omitted, prompts interactively)")
    admin_init.add_argument("--no-must-change", action="store_true", help="Do not enforce password change at first web login")
    admin_init.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")

    # admin reset-password
    admin_reset = admin_sub.add_parser("reset-password", help="Reset/rotate administrator password without losing platform data")
    admin_reset.add_argument("--username", default="admin", help="Administrator username (default: admin)")
    admin_reset.add_argument("--password", "-p", help="New administrator password (if omitted, prompts interactively)")
    admin_reset.add_argument("--must-change", action="store_true", help="Enforce password change at next web login")
    admin_reset.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")

    # admin status
    admin_status = admin_sub.add_parser("status", help="Inspect administrator account status without revealing secrets")
    admin_status.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")

    return parser


def handle_parse(args: argparse.Namespace) -> None:
    """Handle parse command."""
    events = parse_events_file(args.file)
    print(f"[+] Successfully parsed {len(events)} security event(s) from '{args.file}'.\n")

    if args.json:
        print(json.dumps([e.to_dict() for e in events], indent=2))
    else:
        header = f"{'EVENT ID':<25} {'TIMESTAMP (UTC)':<22} {'TYPE':<16} {'ACTION':<10} {'STATUS':<9} {'USER':<15} {'SOURCE IP':<16}"
        print(header)
        print("-" * len(header))
        for event in events:
            iso_time = event.timestamp.strftime("%Y-%m-%d %H:%M:%SZ")
            print(
                f"{event.event_id:<25} {iso_time:<22} {event.event_type:<16} "
                f"{event.action:<10} {event.status:<9} {event.user:<15} {event.source_ip:<16}"
            )


def handle_rules(args: argparse.Namespace) -> None:
    """Handle rules command."""
    engine = DetectionEngine()
    rules = engine.list_rules()
    if getattr(args, "json", False):
        print(json.dumps([r.metadata for r in rules], indent=2))
    else:
        print(f"[+] TraceProof Detection Rule Pack ({len(rules)} registered rules):\n")
        header = f"{'RULE ID':<12} {'SEVERITY':<10} {'MITRE ATT&CK':<24} {'RULE NAME':<35}"
        print(header)
        print("-" * len(header))
        for r in rules:
            meta = r.metadata
            attack = meta.get("mitre_attack", {})
            attack_str = f"{attack.get('technique_id', 'N/A')} ({attack.get('technique_name', 'N/A')})"
            if len(attack_str) > 23:
                attack_str = attack_str[:20] + "..."
            print(f"{r.rule_id:<12} {r.severity.upper():<10} {attack_str:<24} {r.rule_name:<35}")


def handle_validate(args: argparse.Namespace) -> None:
    """Handle validate command."""
    runner = ValidationRunner()
    scenarios = runner.load_scenarios(args.corpus)
    report = runner.run_suite(scenarios, rule_filter=args.rule)

    if args.export_json:
        json_content = generate_json_report(report)
        path = export_report_file(json_content, args.export_json, overwrite=args.overwrite)
        print(f"[+] Exported JSON validation report to: '{path}'")

    if args.export_markdown:
        md_content = generate_markdown_report(report)
        path = export_report_file(md_content, args.export_markdown, overwrite=args.overwrite)
        print(f"[+] Exported Markdown validation report to: '{path}'")

    if args.json:
        print(generate_json_report(report))
    else:
        bench = report.benchmark
        status_label = "[PASS]" if report.overall_passed else "[FAIL]"
        print(f"{'='*80}")
        print("TraceProof Detection Validation & Quality Evaluation Suite")
        print(f"{'='*80}")
        print(f"  Report ID            : {report.report_id}")
        print(f"  Evaluation Timestamp : {report.generated_at}")
        print(f"  Overall Status       : {status_label} ({report.passed_scenarios}/{report.total_scenarios} scenarios passed)")
        print(f"  Scenarios Evaluated  : {bench.total_scenarios}")
        print(f"  Events Evaluated     : {bench.total_events} ({bench.valid_events} valid, {bench.total_events - bench.valid_events} dropped malformed)")
        print(f"  Benchmark Runtime    : {bench.duration_seconds * 1000.0:.2f} ms ({bench.throughput_events_per_sec:,.0f} events/sec)")
        env = bench.environment
        print(f"  Host Environment     : {env.get('os')} {env.get('os_release')} ({env.get('architecture')}), Python {env.get('python_version')}")
        print()
        print("[+] Rule Quality & Specification Adherence Metrics:")
        header = f"{'RULE ID':<10} {'RULE NAME':<34} {'TP':<4} {'FP':<4} {'FN':<4} {'TN':<4} {'PRECISION':<11} {'RECALL':<10} {'F1':<8}"
        print(header)
        print("-" * len(header))
        for r_id, m in sorted(report.rule_metrics.items()):
            prec = f"{m.precision:.1%}" if m.precision is not None else "N/A"
            rec = f"{m.recall:.1%}" if m.recall is not None else "N/A"
            f1 = f"{m.f1_score:.3f}" if m.f1_score is not None else "N/A"
            print(f"{m.rule_id:<10} {m.rule_name[:32]:<34} {m.true_positives:<4} {m.false_positives:<4} {m.false_negatives:<4} {m.true_negatives:<4} {prec:<11} {rec:<10} {f1:<8}")
        print()

        if getattr(args, "verbose", False):
            print("[+] Detailed Scenario Breakdown:")
            sc_header = f"{'SCENARIO ID':<25} {'TARGET':<10} {'TYPE':<16} {'EVENTS':<7} {'RESULT':<8} {'EXPECTED':<12} {'ACTUAL':<12}"
            print(sc_header)
            print("-" * len(sc_header))
            for sc in report.scenario_results:
                res_str = "PASS" if sc.passed else "FAIL"
                exp_str = ",".join(sc.expected_rule_ids) if sc.expected_rule_ids else "None"
                act_str = ",".join(sc.actual_rule_ids) if sc.actual_rule_ids else "None"
                print(f"{sc.scenario_id:<25} {sc.target_rule:<10} {sc.scenario_type:<16} {sc.events_count:<7} {res_str:<8} {exp_str:<12} {act_str:<12}")
            print()

        if not report.overall_passed:
            print("[-] Validation Mismatches Detected:")
            for sc in report.scenario_results:
                if not sc.passed:
                    print(f"  * {sc.scenario_id} ({sc.name}): {sc.explanation}")
            print()

        print("[!] Note: Synthetic scenario metrics validate specification adherence and boundary conditions.")
        print("    They do NOT establish real-world production accuracy or noise immunity.")

    if not report.overall_passed:
        sys.exit(1)


def handle_detect(args: argparse.Namespace) -> None:
    """Handle detect command."""
    engine = DetectionEngine()

    if getattr(args, "list_rules", False):
        handle_rules(args)
        return

    if not args.file:
        print("[-] Error: 'file' argument is required unless using --list-rules.", file=sys.stderr)
        sys.exit(1)

    repo = EventRepository(args.db)
    source_id = getattr(args, "source_id", None)
    if source_id:
        run_record = repo.ingest_file_with_telemetry(args.file, source_id=source_id)
        inserted_count = run_record.accepted_count
        duplicate_count = run_record.duplicate_count
        total_count = run_record.accepted_count + run_record.duplicate_count + run_record.malformed_count
    else:
        events = parse_events_file(args.file)
        ingest_res = repo.ingest_events(events)
        inserted_count = ingest_res.inserted
        duplicate_count = ingest_res.duplicates
        total_count = ingest_res.total

    exec_res = engine.evaluate_and_persist(repo, events=repo.get_events(), rule_ids=args.rules)
    repo.close()

    evaluated_rules_count = len(args.rules) if args.rules else len(engine.rules)

    if args.json:
        output = {
            "ingestion": {
                "source_file": args.file,
                "database": args.db,
                "source_id": source_id,
                "inserted": inserted_count,
                "duplicates": duplicate_count,
                "total_input": total_count,
            },
            "detection": {
                "rules_evaluated": evaluated_rules_count,
                "total_alerts": exec_res.total_alerts_detected,
                "new_alerts_saved": exec_res.new_alerts_saved,
                "duplicate_alerts_ignored": exec_res.duplicate_alerts_ignored,
            },
            "alerts": [a.to_dict() for a in exec_res.alerts],
        }
        print(json.dumps(output, indent=2))
    else:
        print(f"[+] Event Ingestion Complete:")
        print(f"    - Database target : {args.db}")
        if source_id:
            print(f"    - Telemetry Source: {source_id}")
        print(f"    - New events saved: {inserted_count}")
        print(f"    - Duplicates skipped: {duplicate_count} (Idempotent)")
        print(f"    - Total processed : {total_count}\n")

        print(f"[+] Detection Engine Run Complete:")
        print(f"    - Rules evaluated        : {evaluated_rules_count}")
        print(f"    - Total alerts detected  : {exec_res.total_alerts_detected}")
        print(f"    - New alerts persisted   : {exec_res.new_alerts_saved}")
        print(f"    - Duplicates deduplicated: {exec_res.duplicate_alerts_ignored}\n")

        if exec_res.alerts:
            for alert in exec_res.alerts:
                print(format_alert_text(alert))
                print()
        else:
            print("    No detection alerts triggered (normal traffic).")


def handle_alert(args: argparse.Namespace) -> None:
    """Handle alert subcommands."""
    repo = EventRepository(args.db)
    try:
        if args.alert_action == "list":
            sort_order = "DESC" if getattr(args, "desc", False) else "ASC"
            alerts = repo.get_alerts(
                status=getattr(args, "status", None),
                severity=getattr(args, "severity", None),
                rule_id=getattr(args, "rule_id", None),
                username=getattr(args, "user", None),
                source_ip=getattr(args, "source_ip", None),
                priority=getattr(args, "priority", None),
                assigned_to=getattr(args, "assigned_to", None),
                limit=getattr(args, "limit", None),
                sort_by=getattr(args, "sort", "triggered_at"),
                sort_order=sort_order,
            )
            if args.json:
                print(json.dumps([a.to_dict() for a in alerts], indent=2))
            else:
                print(f"[+] SOC Alert Queue in '{args.db}' ({len(alerts)} alerts matching filter):\n")
                if not alerts:
                    print("    No alerts found matching filter criteria.")
                    return

                header = f"{'ALERT ID':<22} {'PRIORITY':<9} {'STATUS':<14} {'SEVERITY':<10} {'RULE ID':<10} {'USER':<14} {'ASSIGNED':<12} {'TRIGGERED (UTC)':<20}"
                print(header)
                print("-" * len(header))
                for a in alerts:
                    ts = a.triggered_at.strftime("%Y-%m-%d %H:%M:%SZ")
                    prio = a.priority or "N/A"
                    assign = a.assigned_to or "unassigned"
                    print(
                        f"{a.alert_id:<22} {prio:<9} {a.status.upper():<14} {a.severity.upper():<10} "
                        f"{a.rule_id:<10} {a.username:<14} {assign:<12} {ts:<20}"
                    )

        elif args.alert_action == "view":
            alert = repo.get_alert_by_id(args.alert_id)
            if alert is None:
                raise AlertNotFoundError(args.alert_id)

            supporting_events = repo.get_alert_supporting_events(args.alert_id)
            history = repo.get_alert_history(args.alert_id)

            if args.json:
                data = alert.to_dict()
                data["supporting_events"] = [e.to_dict() for e in supporting_events]
                data["audit_history"] = [h.to_dict() for h in history]
                print(json.dumps(data, indent=2))
            else:
                print(format_alert_text(alert))
                print()
                print(f"[+] Supporting Evidence Events ({len(supporting_events)} total):")
                if supporting_events:
                    ev_hdr = f"  {'EVENT ID':<22} {'TIMESTAMP (UTC)':<22} {'ACTION':<10} {'STATUS':<9} {'USER':<14} {'IP':<15}"
                    print(ev_hdr)
                    print("  " + "-" * (len(ev_hdr) - 2))
                    for ev in supporting_events:
                        ts = ev.timestamp.strftime("%Y-%m-%d %H:%M:%SZ")
                        print(f"  {ev.event_id:<22} {ts:<22} {ev.action:<10} {ev.status:<9} {ev.user:<14} {ev.source_ip:<15}")
                print()
                print(f"[+] Alert Activity and Audit Trail ({len(history)} entries):")
                if history:
                    hist_hdr = f"  {'TIMESTAMP (UTC)':<22} {'ACTOR':<12} {'ACTION':<18} {'FIELD':<12} {'OLD':<12} {'NEW':<12} {'REASON'}"
                    print(hist_hdr)
                    print("  " + "-" * (len(hist_hdr) - 2))
                    for h in history:
                        ts = h.timestamp.strftime("%Y-%m-%d %H:%M:%SZ")
                        prev_v = h.previous_value or "-"
                        new_v = h.new_value or "-"
                        fld = h.field_name or "-"
                        rsn = h.reason or ""
                        print(f"  {ts:<22} {h.actor:<12} {h.action:<18} {fld:<12} {prev_v:<12} {new_v:<12} {rsn}")
                else:
                    print("  No audit history recorded.")

        elif args.alert_action == "update-status":
            triage_svc = SOCTriageService(repo)
            updated = triage_svc.triage_alert(
                alert_id=args.alert_id,
                new_status=args.status,
                disposition_reason=args.reason,
                actor=args.analyst,
            )
            if args.json:
                print(json.dumps(updated.to_dict(), indent=2))
            else:
                print(f"[+] Alert Status Updated:")
                print(f"    - Alert ID      : {updated.alert_id}")
                print(f"    - New Status    : {updated.status.upper()}")
                print(f"    - Updated By    : {args.analyst}")
                if updated.disposition_reason:
                    print(f"    - Disposition   : {updated.disposition_reason}")

        elif args.alert_action == "assign":
            updated = repo.assign_alert(
                alert_id=args.alert_id,
                assigned_to=args.analyst,
                reason=args.reason,
            )
            if args.json:
                print(json.dumps(updated.to_dict(), indent=2))
            else:
                print(f"[+] Alert Assigned:")
                print(f"    - Alert ID      : {updated.alert_id}")
                print(f"    - Assigned To   : {updated.assigned_to}")
                print(f"    - Status        : {updated.status.upper()}")

        elif args.alert_action == "history":
            history = repo.get_alert_history(args.alert_id)
            if args.json:
                print(json.dumps([h.to_dict() for h in history], indent=2))
            else:
                print(f"[+] Audit History for Alert '{args.alert_id}' ({len(history)} entries):\n")
                if not history:
                    print("    No history records found for this alert.")
                    return

                hist_hdr = f"{'TIMESTAMP (UTC)':<22} {'ACTOR':<12} {'ACTION':<18} {'FIELD':<12} {'OLD':<12} {'NEW':<12} {'REASON'}"
                print(hist_hdr)
                print("-" * len(hist_hdr))
                for h in history:
                    ts = h.timestamp.strftime("%Y-%m-%d %H:%M:%SZ")
                    prev_v = h.previous_value or "-"
                    new_v = h.new_value or "-"
                    fld = h.field_name or "-"
                    rsn = h.reason or ""
                    print(f"{ts:<22} {h.actor:<12} {h.action:<18} {fld:<12} {prev_v:<12} {new_v:<12} {rsn}")

        elif args.alert_action == "summary":
            summary = repo.get_alert_summary()
            if args.json:
                print(json.dumps(summary, indent=2))
            else:
                print(f"[+] SOC Alert Queue Summary (Database: '{args.db}'):\n")
                print(f"  Total Stored Alerts  : {summary['total_alerts']}")
                print(f"  Unassigned Alerts    : {summary['unassigned_alerts']}\n")

                print("  Status Breakdown:")
                for st, count in summary["by_status"].items():
                    print(f"    - {st:<16} : {count}")
                print()

                print("  Priority Breakdown (Operational Queue):")
                for pr, count in summary["by_priority"].items():
                    print(f"    - {pr:<16} : {count}")
                print()

                print("  Severity Breakdown (Detector Intrinsic):")
                for sv, count in summary["by_severity"].items():
                    print(f"    - {sv:<16} : {count}")
                print()

                print("  Rule Breakdown:")
                for r_id, count in summary["by_rule"].items():
                    print(f"    - {r_id:<16} : {count}")
    finally:
        repo.close()


def handle_sources(args: argparse.Namespace) -> None:
    """Handle telemetry sources and ingestion runs."""
    repo = EventRepository(args.db)
    try:
        if args.sources_action == "list":
            sources = repo.list_sources()
            if args.json:
                print(json.dumps([s.to_dict() for s in sources], indent=2))
            else:
                print(f"[+] Registered Telemetry Sources in '{args.db}' ({len(sources)} total):\n")
                if not sources:
                    print("    No telemetry sources registered.")
                    return
                hdr = f"{'SOURCE ID':<16} {'TYPE':<10} {'FORMAT':<8} {'STATUS':<12} {'LAST INGESTED':<22} {'NAME'}"
                print(hdr)
                print("-" * len(hdr))
                for s in sources:
                    last_str = s.last_ingested_at.strftime("%Y-%m-%d %H:%M:%SZ") if s.last_ingested_at else "never"
                    print(f"{s.source_id:<16} {s.source_type:<10} {s.format:<8} {s.most_recent_status:<12} {last_str:<22} {s.name}")

        elif args.sources_action == "register":
            source = repo.register_source(
                source_id=args.source_id,
                name=args.name,
                source_type=args.source_type,
                format=args.format,
                description=args.desc,
            )
            if args.json:
                print(json.dumps(source.to_dict(), indent=2))
            else:
                print(f"[+] Successfully Registered Telemetry Source:")
                print(f"    - Source ID   : {source.source_id}")
                print(f"    - Name        : {source.name}")
                print(f"    - Type        : {source.source_type}")
                print(f"    - Format      : {source.format}")
                if source.description:
                    print(f"    - Description : {source.description}")

        elif args.sources_action == "runs":
            runs = repo.list_ingestion_runs(source_id=args.source_id, limit=args.limit)
            if args.json:
                print(json.dumps([r.to_dict() for r in runs], indent=2))
            else:
                print(f"[+] Recent Telemetry Ingestion Runs ({len(runs)} total):\n")
                if not runs:
                    print("    No ingestion runs recorded.")
                    return
                hdr = f"{'RUN ID':<18} {'SOURCE ID':<14} {'STATUS':<10} {'ACCEPTED':<9} {'DUPLICATES':<11} {'MALFORMED':<10} {'STARTED (UTC)':<20}"
                print(hdr)
                print("-" * len(hdr))
                for r in runs:
                    src = r.source_id or "ad-hoc"
                    start_str = r.started_at.strftime("%Y-%m-%d %H:%M:%SZ")
                    print(
                        f"{r.run_id:<18} {src:<14} {r.status.upper():<10} {r.accepted_count:<9} "
                        f"{r.duplicate_count:<11} {r.malformed_count:<10} {start_str:<20}"
                    )
                    if r.error_summary:
                        print(f"      [!] Notes: {r.error_summary}")
    finally:
        repo.close()


def handle_playbook(args: argparse.Namespace) -> None:
    """Handle safe response playbooks."""
    registry = PlaybookRegistry()

    if args.playbook_action == "list":
        playbooks = registry.list_playbooks()
        if args.json:
            print(json.dumps([pb.to_dict() for pb in playbooks], indent=2))
        else:
            print(f"[+] TraceProof Safe SOC Response Playbooks ({len(playbooks)} available):\n")
            hdr = f"{'PLAYBOOK ID':<16} {'VER':<7} {'TRIGGERING RULES':<26} {'NAME'}"
            print(hdr)
            print("-" * len(hdr))
            for pb in playbooks:
                rules_str = ", ".join(pb.triggering_rules)
                print(f"{pb.playbook_id:<16} {pb.version:<7} {rules_str:<26} {pb.name}")
            print()
            print("[!] SAFETY NOTICE: All playbooks provide advisory guidance and simulations.")
            print("    TraceProof NEVER alters production systems, kills processes, or locks accounts.")

    elif args.playbook_action == "preview":
        pb = registry.get_playbook(args.playbook_id)
        if pb is None:
            print(f"[-] Error: Playbook '{args.playbook_id}' not found.", file=sys.stderr)
            sys.exit(1)

        if args.json:
            print(json.dumps(pb.to_dict(), indent=2))
        else:
            print(f"{'='*78}")
            print(f"PLAYBOOK PREVIEW: {pb.name} ({pb.playbook_id} v{pb.version})")
            print(f"{'='*78}")
            print(f"Description:\n  {pb.description}\n")
            print(f"Triggering Rules : {', '.join(pb.triggering_rules)}")
            print(f"Human Approval   : {'Required before live action' if pb.requires_human_approval else 'Not required'}\n")
            print(f"Standard Response Procedure ({len(pb.steps)} steps):")
            for step in pb.steps:
                appr_str = "[APPROVAL REQUIRED]" if step.requires_approval else "[AUTOMATED/REVIEW]"
                print(f"  Step {step.step_number}: {step.title} {appr_str}")
                print(f"    Type     : {step.action_type}")
                print(f"    Action   : {step.description}")
                print(f"    Guidance : {step.guidance}\n")
            print(f"> {pb.safety_disclaimer}")
            print(f"{'='*78}")

    elif args.playbook_action == "simulate":
        repo = EventRepository(args.db)
        try:
            pb = registry.get_playbook(args.playbook_id)
            if pb is None:
                print(f"[-] Error: Playbook '{args.playbook_id}' not found.", file=sys.stderr)
                sys.exit(1)

            alert = repo.get_alert_by_id(args.alert_id)
            if alert is None:
                raise AlertNotFoundError(args.alert_id)

            result = simulate_playbook_execution(
                playbook=pb,
                alert=alert,
                analyst=args.analyst,
                approved=getattr(args, "approve", False),
            )
            repo.record_playbook_run(result)

            if args.json:
                print(json.dumps(result.to_dict(), indent=2))
            else:
                print(f"[+] Safe Response Playbook Simulation Complete:")
                print(f"    - Simulation Run ID : {result.run_id}")
                print(f"    - Playbook          : {pb.name} ({pb.playbook_id})")
                print(f"    - Target Alert ID   : {result.alert_id}")
                print(f"    - Analyst           : {result.analyst}")
                print(f"    - Human Approved    : {'YES' if result.approved else 'PENDING APPROVAL (--approve flag omitted)'}")
                print(f"    - Status            : {result.status.upper()}\n")

                print(f"  Simulated Advisory Steps ({len(result.simulated_actions)} total):")
                for act in result.simulated_actions:
                    print(f"    #{act['step_number']} {act['title']} [{act['status'].upper()}]")
                    print(f"       Action Type : {act['action_type']} (Simulated: {act['simulated']}, Live Action Prevented: {act['live_execution_prevented']})")
                    print(f"       Guidance    : {act['advisory_notes']}")
                print()
                print(f"  Audit Record Summary: {result.summary}")
                print(f"\n[!] Notice: Simulation successfully recorded in database audit log.")
                print(f"    Zero production systems were modified.")
        finally:
            repo.close()


def handle_case(args: argparse.Namespace) -> None:
    """Handle case management subcommands."""
    repo = EventRepository(args.db)

    try:
        if args.case_action == "create":
            case = repo.create_case(
                title=args.title,
                summary=args.summary,
                severity=args.severity,
                assigned_analyst=args.analyst,
                alert_ids=args.alert_ids,
            )
            if args.json:
                print(json.dumps(case.to_dict(), indent=2))
            else:
                print(f"[+] Investigation Case Created:")
                print(f"    - Case ID  : {case.case_id}")
                print(f"    - Title    : {case.title}")
                print(f"    - Status   : {case.status.upper()}")
                print(f"    - Severity : {case.severity.upper()}")
                print(f"    - Analyst  : {case.assigned_analyst}")
                print(f"    - Alerts   : {len(case.alert_ids)} attached ({', '.join(case.alert_ids) or 'None'})")

        elif args.case_action == "list":
            cases = repo.list_cases(status=args.status)
            if args.json:
                print(json.dumps([c.to_dict() for c in cases], indent=2))
            else:
                print(f"[+] Investigation Cases in '{args.db}' ({len(cases)} total):\n")
                if not cases:
                    print("    No cases found.")
                    return
                header = f"{'CASE ID':<18} {'STATUS':<14} {'SEVERITY':<10} {'ALERTS':<8} {'TITLE':<30}"
                print(header)
                print("-" * len(header))
                for c in cases:
                    print(
                        f"{c.case_id:<18} {c.status.upper():<14} {c.severity.upper():<10} {len(c.alert_ids):<8} {c.title:<30}"
                    )

        elif args.case_action == "view":
            case = repo.get_case(args.case_id)
            if not case:
                raise CaseNotFoundError(args.case_id)

            alerts = repo.get_case_alerts(args.case_id)
            notes = repo.get_case_notes(args.case_id)

            if args.json:
                res = {
                    "case": case.to_dict(),
                    "alerts": [a.to_dict() for a in alerts],
                    "notes": [n.to_dict() for n in notes],
                }
                print(json.dumps(res, indent=2))
            else:
                print(f"{'='*78}")
                print(f"CASE {case.case_id}: {case.title} [{case.status.upper()}]")
                print(f"{'='*78}")
                print(f"  Summary          : {case.summary or 'None'}")
                print(f"  Severity         : {case.severity.upper()}")
                print(f"  Assigned Analyst : {case.assigned_analyst}")
                print(f"  Created At       : {case.created_at.strftime('%Y-%m-%d %H:%M:%SZ')}")
                print(f"  Last Updated     : {case.updated_at.strftime('%Y-%m-%d %H:%M:%SZ')}")
                print(f"  Attached Alerts  : {len(alerts)}")
                for a in alerts:
                    print(f"    - {a.alert_id} ({a.rule_id} - {a.rule_name}) [Severity: {a.severity.upper()}]")
                print(f"  Analyst Notes    : {len(notes)}")
                for n in notes:
                    print(f"    - [{n.created_at.strftime('%Y-%m-%d %H:%M:%SZ')} by {n.analyst}]: {n.content}")
                print(f"{'='*78}")

        elif args.case_action == "update":
            updated = repo.update_case(
                case_id=args.case_id,
                status=args.status,
                summary=args.summary,
                title=args.title,
            )
            if args.json:
                print(json.dumps(updated.to_dict(), indent=2))
            else:
                print(f"[+] Case '{updated.case_id}' successfully updated:")
                print(f"    - Title   : {updated.title}")
                print(f"    - Status  : {updated.status.upper()}")
                print(f"    - Summary : {updated.summary or 'None'}")

        elif args.case_action == "attach":
            attached = repo.attach_alert_to_case(args.case_id, args.alert_id)
            if args.json:
                print(json.dumps({"case_id": args.case_id, "alert_id": args.alert_id, "newly_attached": attached}, indent=2))
            else:
                if attached:
                    print(f"[+] Alert '{args.alert_id}' successfully attached to case '{args.case_id}'.")
                else:
                    print(f"[*] Alert '{args.alert_id}' was already attached to case '{args.case_id}' (Idempotent).")

        elif args.case_action == "add-note":
            note = repo.add_case_note(args.case_id, content=args.content, analyst=args.analyst)
            if args.json:
                print(json.dumps(note.to_dict(), indent=2))
            else:
                print(f"[+] Note added to case '{args.case_id}':")
                print(f"    - Note ID : {note.note_id}")
                print(f"    - Analyst : {note.analyst}")
                print(f"    - Time    : {note.created_at.strftime('%Y-%m-%d %H:%M:%SZ')}")
                print(f"    - Content : {note.content}")

        elif args.case_action == "list-notes":
            notes = repo.get_case_notes(args.case_id)
            if args.json:
                print(json.dumps([n.to_dict() for n in notes], indent=2))
            else:
                print(f"[+] Investigation Notes for Case '{args.case_id}' ({len(notes)} total):\n")
                if not notes:
                    print("    No notes recorded for this case.")
                    return
                for idx, n in enumerate(notes, start=1):
                    ts = n.created_at.strftime("%Y-%m-%d %H:%M:%SZ")
                    print(f"  #{idx} [{ts} by {n.analyst}] (ID: {n.note_id}):")
                    print(f"     {n.content}\n")

        elif args.case_action == "timeline":
            service = TimelineService(repo)
            timeline = service.build_case_timeline(args.case_id)
            if args.json:
                print(json.dumps(timeline.to_dict(), indent=2))
            else:
                print(f"[+] Evidence Timeline for Case '{args.case_id}':")
                print(f"    - Total Evidence Events: {timeline.total_events}")
                print(f"    - Total Linked Alerts  : {timeline.total_alerts}\n")

                if not timeline.events:
                    print("    No evidence events linked to this case.")
                    return

                header = f"{'TIMESTAMP (UTC)':<22} {'EVENT ID':<24} {'ACTION':<10} {'STATUS':<9} {'USER':<14} {'SOURCE IP':<15} {'LINKED ALERTS':<20}"
                print(header)
                print("-" * len(header))
                for ev in timeline.events:
                    ts = ev.timestamp.strftime("%Y-%m-%d %H:%M:%SZ")
                    linked = ", ".join(ev.related_alert_ids)
                    print(
                        f"{ts:<22} {ev.event_id:<24} {ev.action:<10} {ev.status:<9} "
                        f"{ev.user:<14} {ev.source_ip:<15} {linked:<20}"
                    )

        elif args.case_action == "report":
            generator = IncidentReportGenerator(repo)
            if args.output:
                path = generator.export_report(
                    case_id=args.case_id,
                    output_path=args.output,
                    report_format=args.format,
                    overwrite=args.overwrite,
                )
                print(f"[+] Successfully exported {args.format.upper()} incident report to: '{path}'")
            else:
                if args.format == "json":
                    print(json.dumps(generator.generate_json_report(args.case_id), indent=2))
                else:
                    print(generator.generate_markdown_report(args.case_id))
        else:
            print("Please specify a valid case action (create, list, view, update, attach, add-note, list-notes, timeline, report).")
    finally:
        repo.close()


def handle_admin(args: argparse.Namespace) -> None:
    """Handle admin management subcommands."""
    import getpass
    from traceproof.auth.service import AuthService, WeakPasswordError
    from traceproof.storage.repository import EventRepository
    from traceproof.storage.db import init_db

    db_path = Path(args.db)
    init_db(db_path)
    repo = EventRepository(db_path)
    auth_svc = AuthService(repo)

    try:
        if args.admin_action == "init":
            cursor = repo.conn.cursor()
            cursor.execute("SELECT user_id FROM users WHERE username = ? AND role = 'admin';", (args.username,))
            if cursor.fetchone():
                print(f"[!] Administrator account '{args.username}' already exists in {db_path.name}.")
                print(f"[i] To rotate the password, run: python -m traceproof admin reset-password")
                return

            pw = args.password
            if not pw:
                pw1 = getpass.getpass(f"Enter initial administrator password for '{args.username}': ")
                pw2 = getpass.getpass("Confirm initial administrator password: ")
                if pw1 != pw2:
                    print("[-] Error: Passwords do not match.", file=sys.stderr)
                    sys.exit(1)
                pw = pw1

            must_change = not getattr(args, "no_must_change", False)
            auth_svc.bootstrap_admin(pw, username=args.username, must_change=must_change)
            print(f"[+] Administrator account '{args.username}' initialized successfully.")
            print(f"[+] Hashed credentials stored securely in {db_path.name}.")
            if must_change:
                print(f"[i] First-login password change is enforced at next web console login (127.0.0.1:5173).")

        elif args.admin_action == "reset-password":
            pw = args.password
            if not pw:
                pw1 = getpass.getpass(f"Enter new administrator password for '{args.username}': ")
                pw2 = getpass.getpass("Confirm new administrator password: ")
                if pw1 != pw2:
                    print("[-] Error: Passwords do not match.", file=sys.stderr)
                    sys.exit(1)
                pw = pw1

            must_change = getattr(args, "must_change", False)
            auth_svc.reset_admin_password(pw, username=args.username, must_change=must_change)
            print(f"[+] Administrator password for '{args.username}' rotated successfully.")
            print(f"[+] All existing active sessions for '{args.username}' have been invalidated.")
            print(f"[+] Application data, alerts, cases, and telemetry preserved.")

        elif args.admin_action == "status":
            cursor = repo.conn.cursor()
            cursor.execute("SELECT user_id, username, email, is_active, created_at, updated_at FROM users WHERE role = 'admin';")
            rows = cursor.fetchall()
            if not rows:
                print(f"[-] No administrator account found in {db_path.name}.")
                print(f"[i] Run 'python -m traceproof admin init' to set up initial credentials.")
                return

            print(f"[+] Local Administrator Status ({db_path.name}):")
            for r in rows:
                req_change = auth_svc.requires_password_change(r["user_id"])
                print(f"    - Username: {r['username']}")
                print(f"    - Email: {r['email']}")
                print(f"    - Active: {'Yes' if r['is_active'] else 'No'}")
                print(f"    - Password Change Required: {'Yes' if req_change else 'No'}")
                print(f"    - Last Updated: {r['updated_at']}")
    except WeakPasswordError as e:
        print(f"[-] Password Validation Error: {e}", file=sys.stderr)
        sys.exit(1)
    finally:
        repo.close()


def main() -> None:
    """Entry point for the TraceProof CLI."""
    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    try:
        if args.command == "parse":
            handle_parse(args)
        elif args.command == "detect":
            handle_detect(args)
        elif args.command == "rules":
            handle_rules(args)
        elif args.command == "validate":
            handle_validate(args)
        elif args.command == "alert":
            if not getattr(args, "alert_action", None):
                print("Please specify an alert action: list")
                sys.exit(1)
            handle_alert(args)
        elif args.command == "case":
            if not getattr(args, "case_action", None):
                print("Please specify a case action (create, list, view, update, attach, add-note, list-notes, timeline, report)")
                sys.exit(1)
            handle_case(args)
        elif args.command == "sources":
            if not getattr(args, "sources_action", None):
                print("Please specify a sources action: list, register, runs")
                sys.exit(1)
            handle_sources(args)
        elif args.command == "playbook":
            if not getattr(args, "playbook_action", None):
                print("Please specify a playbook action: list, preview, simulate")
                sys.exit(1)
            handle_playbook(args)
        elif args.command == "admin":
            if not getattr(args, "admin_action", None):
                print("Please specify an admin action: init, reset-password, status")
                sys.exit(1)
            handle_admin(args)
        else:
            parser.print_help()
    except (EventParsingError, FileNotFoundError) as err:
        print(f"[-] Parsing Error: {err}", file=sys.stderr)
        sys.exit(1)
    except FileExistsError as err:
        print(f"[-] File Error: {err}", file=sys.stderr)
        sys.exit(1)
    except InvalidAlertStatusTransitionError as err:
        print(f"[-] Alert Lifecycle Error: {err}", file=sys.stderr)
        sys.exit(1)
    except (CaseError, ValueError) as err:
        print(f"[-] Error: {err}", file=sys.stderr)
        sys.exit(1)
    except Exception as err:
        print(f"[-] Execution Error: {err}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
