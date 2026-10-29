"""Detection Rule PROC-002: Suspicious Child Process Spawned from Office or Script Host."""

from datetime import timezone
from typing import Any, Dict, List, Optional, Sequence, Set

from traceproof.detections.base import BaseDetectionRule
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent

DEFAULT_SUSPICIOUS_PARENTS = (
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
)

DEFAULT_SUSPICIOUS_CHILDREN = (
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "whoami.exe",
    "net.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "curl.exe",
)


class SuspiciousProcessSpawnRule(BaseDetectionRule):
    """Detection Rule PROC-002: Suspicious Child Process Spawned from Office or Script Host.

    Conditions:
    1. Event must be process creation (Event ID 4688 or action in ('spawn', 'exec')).
    2. Parent process matches a monitored host (e.g. Office apps, script interpreters).
    3. Child process matches command interpreters or living-off-the-land binaries.
    4. Triggers high severity alert for anomalous process lineage.
    """

    rule_id = "PROC-002"
    rule_name = "Suspicious Process Lineage Spawned from Office/Script Host"
    description = (
        "A command interpreter or system utility was spawned by an Office application or script host. "
        "Adversaries commonly use weaponized documents (macros, exploits) or HTML applications to spawn "
        "secondary payloads and interactive command shells."
    )
    intended_purpose = (
        "Detect exploitation and initial payload execution via abnormal parent-child process lineage."
    )
    mitre_attack = {
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "subtechnique": "T1059.001",
    }
    attack_tactic = "Execution"
    attack_technique = "Command and Scripting Interpreter"
    attack_technique_id = "T1059"
    attack_subtechnique = "T1059.001"
    required_event_ids = (4688,)
    data_sources = ("Windows Security Event Log",)
    fields_read = ("CommandLine", "NewProcessName", "ParentProcessName", "SubjectUserName")
    required_fields = (
        "event_id",
        "timestamp",
        "event_type",
        "action",
        "user",
    )
    known_limitations = (
        "Requires Windows Security Event 4688 with process command-line auditing enabled via GPO "
        "(Computer Configuration -> Policies -> Administrative Templates -> System -> Audit Process Creation)."
    )
    status = "unit-tested"

    def __init__(
        self,
        suspicious_parents: Optional[Sequence[str]] = None,
        suspicious_children: Optional[Sequence[str]] = None,
        min_threshold: int = 1,
        severity: str = "high",
    ):
        self.suspicious_parents = (
            [p.lower().strip() for p in suspicious_parents]
            if suspicious_parents is not None
            else list(DEFAULT_SUSPICIOUS_PARENTS)
        )
        self.suspicious_children = (
            [c.lower().strip() for c in suspicious_children]
            if suspicious_children is not None
            else list(DEFAULT_SUSPICIOUS_CHILDREN)
        )
        self.min_threshold = int(min_threshold)
        self.severity = str(severity).lower()

    @property
    def thresholds(self) -> Dict[str, Any]:
        return {
            "suspicious_parents": self.suspicious_parents,
            "suspicious_children": self.suspicious_children,
            "min_threshold": self.min_threshold,
            "severity": self.severity,
        }

    def evaluate(self, events: Sequence[SecurityEvent]) -> List[Alert]:
        alerts: List[Alert] = []
        matching_events: List[SecurityEvent] = []

        for event in events:
            is_proc_event = (
                event.details.get("event_id") == 4688
                or (event.event_type == "process" and event.action in ("spawn", "exec"))
            )
            if not is_proc_event:
                continue

            raw_ev = event.raw_event or {}
            parent_proc = (
                event.details.get("parent_process_name")
                or raw_ev.get("ParentProcessName")
                or ""
            ).lower()

            child_proc = (
                event.details.get("process_name")
                or raw_ev.get("NewProcessName")
                or ""
            ).lower()

            parent_match = any(p in parent_proc for p in self.suspicious_parents)
            child_match = any(c in child_proc for c in self.suspicious_children)

            if parent_match and child_match:
                matching_events.append(event)

        if len(matching_events) >= self.min_threshold:
            for ev in matching_events:
                p_name = ev.details.get("parent_process_name") or "unknown_parent"
                c_name = ev.details.get("process_name") or "unknown_child"
                cmd = ev.details.get("command_line") or c_name
                actor = ev.details.get("subject_user_name") or ev.user or "unknown"
                observed = {
                    "parent_process": p_name,
                    "child_process": c_name,
                    "command_line": cmd,
                    "actor": actor,
                    "event_id": ev.details.get("event_id", 4688),
                }
                alert = Alert.create(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    title=f"Suspicious Process Spawned: {c_name} from {p_name}",
                    severity=self.severity,
                    description=self.description,
                    explanation=(
                        f"Suspicious child process '{c_name}' spawned by parent '{p_name}' "
                        f"with command line: {cmd}."
                    ),
                    username=actor,
                    source_ip=ev.source_ip,
                    triggered_at=ev.timestamp,
                    observed_time_window=observed,
                    configured_thresholds=self.thresholds,
                    observed_failures_count=0,
                    supporting_event_ids=[ev.event_id],
                    recommended_action=(
                        f"Terminate suspicious child process '{c_name}' and inspect parent '{p_name}'. "
                        f"Isolate host to prevent potential malicious macro or shellcode execution."
                    ),
                )
                alerts.append(alert)

        return alerts
