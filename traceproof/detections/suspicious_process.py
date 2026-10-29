"""Detection Rule PROC-001: Suspicious Command-Line Indicator."""

from datetime import timezone
from typing import Any, Dict, List, Optional, Sequence, Set

from traceproof.detections.base import BaseDetectionRule
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent

DEFAULT_SUSPICIOUS_INDICATORS = (
    "-encodedcommand",
    "-enc ",
    "-nop -w hidden",
    "-urlcache",
    "vssadmin delete shadows",
)


class SuspiciousProcessExecutionRule(BaseDetectionRule):
    """Detection Rule PROC-001: Suspicious Command-Line Indicator.

    Conditions:
    1. Event type must be 'process' (e.g. action 'spawn', 'exec', 'process_creation').
    2. The command_line or process_name in event details contains a configured indicator.
    3. Records the matched field and indicator value in the alert.
    """

    rule_id = "PROC-001"
    rule_name = "Suspicious Command-Line Indicator"
    description = (
        "Process execution was observed containing an explicit, configurable suspicious command-line "
        "indicator (e.g., encoded command execution or shadow copy deletion). This activity requires "
        "investigation to determine if it is authorized administrative tooling or offensive tradecraft."
    )
    intended_purpose = (
        "Detect process executions that employ stealth flags, payload obfuscation, or administrative "
        "abuse utilities commonly associated with malicious tradecraft."
    )
    mitre_attack = {
        "technique_id": "T1059.001",
        "technique_name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "subtechnique": "T1059.001",
    }
    attack_tactic = "Execution"
    attack_technique = "Command and Scripting Interpreter"
    attack_subtechnique = "T1059.001"
    required_event_ids = (4688, 4104)
    data_sources = ("Windows Security Event Log", "Microsoft-Windows-PowerShell/Operational")
    fields_read = ("CommandLine", "ProcessName", "ParentProcessName", "ScriptBlockText")
    required_fields = (
        "event_id",
        "timestamp",
        "event_type",
        "action",
        "user",
    )
    known_limitations = (
        "String matching on command-line flags can be bypassed by non-standard flag shorteners, "
        "environment variable concatenation/obfuscation, or execution through unmonitored script engines."
    )
    status = "unit-tested"

    def __init__(
        self,
        indicators: Optional[Sequence[str]] = None,
        severity: str = "high",
    ):
        self.indicators = (
            [ind.lower().strip() for ind in indicators]
            if indicators is not None
            else list(DEFAULT_SUSPICIOUS_INDICATORS)
        )
        self.severity = str(severity).lower()

    @property
    def thresholds(self) -> Dict[str, Any]:
        """Return configured indicator thresholds."""
        return {
            "monitored_indicators": list(self.indicators),
            "indicator_count": len(self.indicators),
        }

    def evaluate(self, events: Sequence[SecurityEvent]) -> List[Alert]:
        """Evaluate events against command-line indicator logic."""
        if not events:
            return []

        alerts: List[Alert] = []

        for ev in events:
            if not isinstance(ev, SecurityEvent):
                continue
            if ev.event_type != "process":
                continue
            if not ev.user or ev.timestamp is None:
                continue

            details = ev.details if isinstance(ev.details, dict) else {}
            cmd_line = str(details.get("command_line", "")).strip().lower()
            proc_name = str(details.get("process_name", "")).strip().lower()

            matched_indicator: Optional[str] = None
            matched_field: Optional[str] = None

            for indicator in self.indicators:
                if indicator in cmd_line:
                    matched_indicator = indicator
                    matched_field = "command_line"
                    break
                elif indicator in proc_name:
                    matched_indicator = indicator
                    matched_field = "process_name"
                    break

            if not matched_indicator:
                continue

            raw_cmd = details.get("command_line") or details.get("process_name") or "Unknown"
            host_display = ev.source_ip or details.get("computer") or "local host"
            explanation = (
                f"Observed execution of process with suspicious indicator '{matched_indicator}' "
                f"in field '{matched_field}' for user '{ev.user}' on host '{host_display}'. "
                f"Full command: '{raw_cmd}'."
            )

            rec_action = (
                f"Inspect the complete process lineage (parent process, process tree) for user '{ev.user}' "
                f"on host '{host_display}'. If encoded commands are present, decode the base64 payload to "
                f"inspect the underlying commands and verify whether this execution was authorized."
            )

            observed_window = {
                "matched_field": matched_field,
                "matched_indicator": matched_indicator,
                "execution_time": ev.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "process_name": details.get("process_name", "N/A"),
                "command_line": details.get("command_line", "N/A"),
                "parent_process": details.get("parent_process", "N/A"),
            }

            alert = Alert.create(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                title=f"Suspicious Command-Line Indicator: {matched_indicator} ({ev.user})",
                severity=self.severity,
                description=self.description,
                explanation=explanation,
                username=ev.user,
                source_ip=ev.source_ip,
                triggered_at=ev.timestamp,
                observed_time_window=observed_window,
                configured_thresholds=self.thresholds,
                observed_failures_count=0,
                supporting_event_ids=[ev.event_id],
                recommended_action=rec_action,
            )

            alerts.append(alert)

        return alerts
