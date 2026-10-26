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
    InvalidCaseStatusError,
)
from traceproof.parser.event_parser import parse_events_file
from traceproof.parser.exceptions import EventParsingError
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
        "--list-rules",
        action="store_true",
        help="List all available detection rules in the pack",
    )
    detect_cmd.add_argument("--json", action="store_true", help="Output alerts and summary as JSON")

    # Command: rules
    rules_cmd = subparsers.add_parser("rules", help="List and inspect available detection rules")
    rules_cmd.add_argument("--json", action="store_true", help="Output rules list as JSON")

    # Command: alert
    alert_cmd = subparsers.add_parser("alert", help="View and manage stored detection alerts")
    alert_sub = alert_cmd.add_subparsers(dest="alert_action", help="Alert actions")
    alert_list = alert_sub.add_parser("list", help="List all stored alerts")
    alert_list.add_argument("--db", default="traceproof.db", help="Path to SQLite database file")
    alert_list.add_argument("--json", action="store_true", help="Output alerts as JSON")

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

    events = parse_events_file(args.file)
    repo = EventRepository(args.db)
    ingest_res = repo.ingest_events(events)

    exec_res = engine.evaluate_and_persist(repo, events=repo.get_events(), rule_ids=args.rules)
    repo.close()

    evaluated_rules_count = len(args.rules) if args.rules else len(engine.rules)

    if args.json:
        output = {
            "ingestion": {
                "source_file": args.file,
                "database": args.db,
                "inserted": ingest_res.inserted,
                "duplicates": ingest_res.duplicates,
                "total_input": ingest_res.total,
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
        print(f"    - New events saved: {ingest_res.inserted}")
        print(f"    - Duplicates skipped: {ingest_res.duplicates} (Idempotent)")
        print(f"    - Total processed : {ingest_res.total}\n")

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
    if args.alert_action == "list":
        repo = EventRepository(args.db)
        alerts = repo.get_alerts()
        repo.close()

        if args.json:
            print(json.dumps([a.to_dict() for a in alerts], indent=2))
        else:
            print(f"[+] Stored Alerts in '{args.db}' ({len(alerts)} total):\n")
            if not alerts:
                print("    No alerts found in database.")
                return

            header = f"{'ALERT ID':<22} {'RULE ID':<10} {'SEVERITY':<10} {'USER':<15} {'SOURCE IP':<16} {'TRIGGERED (UTC)':<22}"
            print(header)
            print("-" * len(header))
            for a in alerts:
                ts = a.triggered_at.strftime("%Y-%m-%d %H:%M:%SZ")
                print(
                    f"{a.alert_id:<22} {a.rule_id:<10} {a.severity.upper():<10} {a.username:<15} {a.source_ip:<16} {ts:<22}"
                )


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
        else:
            parser.print_help()
    except (EventParsingError, FileNotFoundError) as err:
        print(f"[-] Parsing Error: {err}", file=sys.stderr)
        sys.exit(1)
    except FileExistsError as err:
        print(f"[-] File Error: {err}", file=sys.stderr)
        sys.exit(1)
    except (CaseError, ValueError) as err:
        print(f"[-] Case Error: {err}", file=sys.stderr)
        sys.exit(1)
    except Exception as err:
        print(f"[-] Execution Error: {err}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
