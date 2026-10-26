"""Incident report generator supporting Markdown and JSON formats."""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Union

from traceproof.investigation.timeline import TimelineService
from traceproof.models.case import CaseNotFoundError
from traceproof.storage.repository import EventRepository


def sanitize_markdown(value: Any) -> str:
    """Sanitize arbitrary strings for safe rendering in Markdown tables and lists."""
    if value is None:
        return "N/A"
    text = str(value)
    # Replace table pipe delimiter and carriage returns to prevent Markdown format corruption
    text = text.replace("|", "\\|").replace("\r", "").replace("\n", " ")
    return text


class IncidentReportGenerator:
    """Generates structured, evidence-linked incident investigation reports."""

    def __init__(self, repository: EventRepository):
        self.repository = repository
        self.timeline_service = TimelineService(repository)

    def generate_json_report(self, case_id: str) -> Dict[str, Any]:
        """Compile a fully serialized JSON incident report."""
        case = self.repository.get_case(case_id)
        if not case:
            raise CaseNotFoundError(case_id)

        alerts = self.repository.get_case_alerts(case_id)
        notes = self.repository.get_case_notes(case_id)
        timeline = self.timeline_service.build_case_timeline(case_id)

        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        return {
            "report_version": "1.0",
            "generated_at": generated_at,
            "case": case.to_dict(),
            "alerts_summary": [a.to_dict() for a in alerts],
            "timeline": timeline.to_dict(),
            "analyst_notes": [n.to_dict() for n in notes],
            "analytical_assessment": {
                "assessment": "Suspicious authentication activity detected and correlated.",
                "disclaimer": (
                    "The detection of multiple failed authentication attempts followed by a successful login "
                    "indicates suspicious anomalous behavior matching brute-force or credential guessing patterns. "
                    "This does NOT definitively prove account compromise. Legitimate user password mistyping "
                    "or synchronization retries can produce matching telemetry. Analysts must inspect "
                    "subsequent session activity and IP reputation before confirming account takeover."
                ),
                "recommended_actions": [
                    "Verify with user whether the login from the reported source IP was authorized.",
                    "Review active sessions, lateral movement, or privilege escalation post-login.",
                    "Check network and firewall logs for concurrent scanning from the source IP.",
                ],
                "known_limitations": [
                    "Threshold-based correlation may produce false positives on corporate NAT gateways.",
                    "Low-and-slow distributed attacks exceeding the configured window require multi-IP correlation.",
                ],
            },
        }

    def generate_markdown_report(self, case_id: str) -> str:
        """Compile a GitHub-flavored Markdown incident report."""
        case = self.repository.get_case(case_id)
        if not case:
            raise CaseNotFoundError(case_id)

        alerts = self.repository.get_case_alerts(case_id)
        notes = self.repository.get_case_notes(case_id)
        timeline = self.timeline_service.build_case_timeline(case_id)

        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
        created_utc = case.created_at.strftime("%Y-%m-%d %H:%M:%SZ")
        updated_utc = case.updated_at.strftime("%Y-%m-%d %H:%M:%SZ")

        lines: List[str] = [
            f"# TraceProof Incident Investigation Report",
            f"",
            f"**Report Generated**: `{now_utc}`  ",
            f"**Case ID**: `{case.case_id}`  ",
            f"**Current Status**: `{case.status.upper()}`  ",
            f"**Severity**: `{case.severity.upper()}`  ",
            f"**Assigned Analyst**: `{case.assigned_analyst}`  ",
            f"",
            f"---",
            f"",
            f"## 1. Case Overview",
            f"",
            f"- **Title**: {sanitize_markdown(case.title)}",
            f"- **Summary**: {sanitize_markdown(case.summary or 'No summary provided.')}",
            f"- **Created At**: `{created_utc}`",
            f"- **Last Updated**: `{updated_utc}`",
            f"- **Attached Alerts**: {len(alerts)}",
            f"- **Supporting Evidence Events**: {timeline.total_events}",
            f"",
            f"---",
            f"",
            f"## 2. Attached Alerts Summary",
            f"",
        ]

        if not alerts:
            lines.append("_No alerts are currently attached to this case._\n")
        else:
            lines.extend([
                f"| Alert ID | Rule ID | Rule Name | Severity | User | Source IP | Triggered At |",
                f"|---|---|---|---|---|---|---|",
            ])
            for a in alerts:
                t_str = a.triggered_at.strftime("%Y-%m-%d %H:%M:%SZ")
                lines.append(
                    f"| `{a.alert_id}` | `{a.rule_id}` | {sanitize_markdown(a.rule_name)} | "
                    f"`{a.severity.upper()}` | `{sanitize_markdown(a.username)}` | "
                    f"`{sanitize_markdown(a.source_ip)}` | `{t_str}` |"
                )
            lines.append("")

            # Alert Explanations & Thresholds
            lines.append("### Detection Logic & Thresholds")
            for a in alerts:
                lines.extend([
                    f"- **Alert `{a.alert_id}`** ({a.rule_name}):",
                    f"  - **Explanation**: {sanitize_markdown(a.explanation)}",
                    f"  - **Thresholds**: {json.dumps(a.configured_thresholds)}",
                    f"  - **Observed Window**: {json.dumps(a.observed_time_window)}",
                    f"  - **Recommended Action**: {sanitize_markdown(a.recommended_action)}",
                ])
            lines.append("")

        lines.extend([
            f"---",
            f"",
            f"## 3. Evidence-Linked Chronological Timeline",
            f"",
        ])

        if not timeline.events:
            lines.append("_No evidence events found for this case._\n")
        else:
            lines.extend([
                f"| Timestamp (UTC) | Event ID | Type | Action | Status | User | Source IP | Supporting Alerts |",
                f"|---|---|---|---|---|---|---|---|",
            ])
            for ev in timeline.events:
                ts_str = ev.timestamp.strftime("%Y-%m-%d %H:%M:%SZ")
                alerts_str = ", ".join(f"`{aid}`" for aid in ev.related_alert_ids)
                lines.append(
                    f"| `{ts_str}` | `{ev.event_id}` | {sanitize_markdown(ev.event_type)} | "
                    f"{sanitize_markdown(ev.action)} | `{ev.status.upper()}` | "
                    f"`{sanitize_markdown(ev.user)}` | `{sanitize_markdown(ev.source_ip)}` | {alerts_str} |"
                )
            lines.append("")

        lines.extend([
            f"---",
            f"",
            f"## 4. Analyst Investigation Notes",
            f"",
        ])

        if not notes:
            lines.append("_No analyst notes have been recorded._\n")
        else:
            for note in notes:
                note_ts = note.created_at.strftime("%Y-%m-%d %H:%M:%SZ")
                lines.extend([
                    f"### Note `{note.note_id}` — Analyst: `{note.analyst}` (`{note_ts}`)",
                    f"",
                    f"{note.content}",
                    f"",
                ])

        lines.extend([
            f"---",
            f"",
            f"## 5. Analytical Assessment & Investigative Guidance",
            f"",
            f"> **Cautionary Notice**: The presence of a suspicious authentication sequence indicates anomalous behavior matching brute-force or credential guessing patterns. It does **not** definitively prove that the account was compromised. A legitimate user mistyping credentials or scheduled service synchronizations can also trigger these thresholds. Analysts must review subsequent session telemetry before confirming compromise.",
            f"",
            f"### Next Steps for the Investigator:",
            f"1. **Confirm Authorization**: Contact user `{alerts[0].username if alerts else 'target'}` out-of-band to confirm if logins from `{alerts[0].source_ip if alerts else 'source IP'}` were legitimate.",
            f"2. **Session Telemetry**: Audit command execution, file modifications, or privilege elevation following successful login.",
            f"3. **IP Scope**: Query SIEM/firewall logs for connections from the same source IP targeting other internal assets.",
            f"",
            f"### Known Limitations:",
            f"- Single-source threshold detection does not cover distributed credential spraying across wide IP pools.",
            f"- Shared corporate proxies / NAT addresses may aggregate unrelated login failures.",
            f"",
            f"---",
            f"_Report compiled by TraceProof Incident Investigation Platform_",
            f"",
        ])

        return "\n".join(lines)

    def export_report(
        self,
        case_id: str,
        output_path: Union[str, Path],
        report_format: str = "markdown",
        overwrite: bool = False,
    ) -> Path:
        """Export case report to a file, preventing silent overwrite unless explicit."""
        path = Path(output_path).resolve()
        if path.exists() and not overwrite:
            raise FileExistsError(
                f"Report file '{path}' already exists. Use overwrite option to replace it."
            )

        clean_format = report_format.strip().lower()
        if clean_format == "json":
            data = self.generate_json_report(case_id)
            content = json.dumps(data, indent=2)
        elif clean_format in ("markdown", "md"):
            content = self.generate_markdown_report(case_id)
        else:
            raise ValueError(f"Unsupported report format '{report_format}'. Supported: 'markdown', 'json'")

        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path
