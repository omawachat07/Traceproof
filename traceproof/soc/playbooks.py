"""Safe SOC Response Playbooks and Simulation Engine for TraceProof.

Provides structured response guidance and deterministic, safe simulation records for alerts.
IMPORTANT SAFETY INVARIANT:
TraceProof response playbooks NEVER modify production systems, terminate processes,
disable accounts, revoke sessions, or change network/firewall configurations.
All actions are strictly advisory recommendations and audit simulations.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple
import uuid

from traceproof.models.alert import Alert
from traceproof.models.soc import (
    Playbook,
    PlaybookExecutionResult,
    PlaybookStep,
)


def get_default_playbooks() -> List[Playbook]:
    """Return standard TraceProof SOC response playbooks."""
    # Playbook 1: Suspicious Authentication Sequence Response
    auth_playbook = Playbook(
        playbook_id="PB-AUTH-001",
        version="1.0.0",
        name="Suspicious Authentication Response Playbook",
        description=(
            "Standard operating procedure for investigating and mitigating suspicious authentication "
            "sequences, including brute-force bursts, horizontal password sprays, and distributed attacks."
        ),
        triggering_rules=("AUTH-001", "AUTH-002", "AUTH-003"),
        supporting_evidence_fields=("user", "source_ip", "timestamp", "observed_failures_count"),
        steps=(
            PlaybookStep(
                step_number=1,
                title="Review Evidence Scope and Anomaly Thresholds",
                action_type="evidence_review",
                description="Inspect the observed time window, failure counts, distinct IP/username counts, and target accounts.",
                guidance="Verify whether failures occurred within seconds of a successful authentication or whether failures were widely dispersed.",
                requires_approval=False,
            ),
            PlaybookStep(
                step_number=2,
                title="Out-of-Band User Verification",
                action_type="user_verification",
                description="Contact the targeted user(s) via a verified secondary channel (phone, corporate chat, in-person).",
                guidance="Confirm whether the user attempted logins from the specified source IP address or was traveling.",
                requires_approval=True,
            ),
            PlaybookStep(
                step_number=3,
                title="Active Session and Network Inspection",
                action_type="session_review",
                description="Query SSO/IdP session logs for active sessions originating from the alerting source IP address.",
                guidance="Identify concurrent active sessions, OAuth application grants, or anomalous device enrollment.",
                requires_approval=False,
            ),
            PlaybookStep(
                step_number=4,
                title="Credential Invalidation and MFA Reseed Recommendation",
                action_type="credential_review",
                description="Formulate an advisory recommendation for password reset and MFA device re-verification.",
                guidance="If user denies login attempt or password spray succeeded, recommend immediate credential rotation.",
                requires_approval=True,
            ),
            PlaybookStep(
                step_number=5,
                title="Lateral Movement Scope Assessment",
                action_type="containment_plan",
                description="Evaluate access logs for internal resources (VPN, databases, file shares) accessed by the account.",
                guidance="Determine if follow-on unauthorized requests were initiated following the suspicious authentication.",
                requires_approval=True,
            ),
        ),
        requires_human_approval=True,
    )

    # Playbook 2: Suspicious Command-Line Execution Response
    proc_playbook = Playbook(
        playbook_id="PB-PROC-001",
        version="1.0.0",
        name="Suspicious Command-Line Indicator Response Playbook",
        description=(
            "Standard operating procedure for triaging process telemetry alerts matching known offensive flags, "
            "such as encoded PowerShell execution, certutil ingress downloads, or Volume Shadow Copy deletion."
        ),
        triggering_rules=("PROC-001",),
        supporting_evidence_fields=("details.command_line", "details.process_name", "user", "source_ip"),
        steps=(
            PlaybookStep(
                step_number=1,
                title="Command-Line Telemetry De-obfuscation",
                action_type="evidence_review",
                description="Decode base64 payload if encoded command observed; inspect parent process lineage.",
                guidance="Check if PowerShell or CMD was spawned by unexpected parents such as web servers or Office applications.",
                requires_approval=False,
            ),
            PlaybookStep(
                step_number=2,
                title="Validate Administrative Intent and Change Tickets",
                action_type="intent_verification",
                description="Review enterprise change management tickets and consult the executing user or system administrator.",
                guidance="Determine whether shadow copy deletion or utility execution corresponds to scheduled backup maintenance.",
                requires_approval=True,
            ),
            PlaybookStep(
                step_number=3,
                title="Host Containment Advisory Assessment",
                action_type="containment_plan",
                description="Simulate host isolation impact analysis to evaluate risk of live network quarantine.",
                guidance="Assess business criticality of the host prior to recommending operational isolation to infrastructure teams.",
                requires_approval=True,
            ),
            PlaybookStep(
                step_number=4,
                title="Shadow Copy and Storage Integrity Inspection",
                action_type="backup_integrity",
                description="If Volume Shadow Copy deletion occurred, verify secondary off-site backup health.",
                guidance="Ensure immutable snapshots are intact and check host for ransomware encryption indicators.",
                requires_approval=False,
            ),
            PlaybookStep(
                step_number=5,
                title="Forensic Artifact Preservation Advisory",
                action_type="forensic_advisory",
                description="Advise system owners to preserve volatile memory and disk triage packages for forensic investigation.",
                guidance="Do not reboot the affected endpoint; coordinate memory capture before any remediation.",
                requires_approval=True,
            ),
        ),
        requires_human_approval=True,
    )

    return [auth_playbook, proc_playbook]


class PlaybookRegistry:
    """Registry managing available SOC response playbooks."""

    def __init__(self, playbooks: Optional[Sequence[Playbook]] = None):
        self._playbooks: Dict[str, Playbook] = {
            pb.playbook_id: pb for pb in (playbooks if playbooks is not None else get_default_playbooks())
        }

    def list_playbooks(self) -> List[Playbook]:
        """Return all registered playbooks."""
        return list(self._playbooks.values())

    def get_playbook(self, playbook_id: str) -> Optional[Playbook]:
        """Retrieve playbook by ID."""
        return self._playbooks.get(playbook_id.strip().upper())

    def find_playbooks_for_rule(self, rule_id: str) -> List[Playbook]:
        """Find matching playbooks for a specific rule ID."""
        target = rule_id.strip().upper()
        return [pb for pb in self.list_playbooks() if target in pb.triggering_rules]


def simulate_playbook_execution(
    playbook: Playbook,
    alert: Alert,
    analyst: str = "analyst",
    approved: bool = True,
) -> PlaybookExecutionResult:
    """Simulate execution of a safe response playbook against an alert.

    Enforces that all steps are marked as simulation / recommendation only.
    No live containment, process termination, or account lockout is ever performed.
    """
    now_utc = datetime.now(timezone.utc)
    run_id = f"sim-{uuid.uuid4().hex[:12]}"
    clean_analyst = analyst.strip() if analyst and analyst.strip() else "analyst"

    simulated_actions: List[Dict[str, Any]] = []

    for step in playbook.steps:
        action_entry = {
            "step_number": step.step_number,
            "title": step.title,
            "action_type": step.action_type,
            "simulated": True,
            "live_execution_prevented": True,
            "status": "simulated_success" if approved else "simulated_pending_approval",
            "evidence_reference": {
                "alert_id": alert.alert_id,
                "rule_id": alert.rule_id,
                "target_identity": alert.username,
                "target_ip": alert.source_ip,
            },
            "advisory_notes": step.guidance,
        }
        simulated_actions.append(action_entry)

    summary = (
        f"Simulated execution of playbook '{playbook.name}' ({playbook.playbook_id}) "
        f"completed by analyst '{clean_analyst}' for alert '{alert.alert_id}'. "
        f"{len(playbook.steps)} advisory step(s) evaluated. No production changes executed."
    )

    return PlaybookExecutionResult(
        run_id=run_id,
        playbook_id=playbook.playbook_id,
        alert_id=alert.alert_id,
        executed_at=now_utc,
        analyst=clean_analyst,
        approved=approved,
        status="simulated",
        simulated_actions=simulated_actions,
        summary=summary,
    )
