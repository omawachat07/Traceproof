"""SOC Triage Service for TraceProof.

Coordinates alert queue management, lifecycle state transitions, analyst assignment,
and seamless escalation into incident investigation cases.
"""

from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence

from traceproof.models.alert import Alert
from traceproof.models.case import Case

if TYPE_CHECKING:
    from traceproof.storage.repository import EventRepository


class SOCTriageService:
    """Orchestrates SOC alert triage, dispositioning, and case escalation workflows."""

    def __init__(self, repository: "EventRepository"):
        self.repo = repository

    def triage_alert(
        self,
        alert_id: str,
        new_status: str,
        assigned_to: Optional[str] = None,
        disposition_reason: Optional[str] = None,
        actor: str = "analyst",
    ) -> Alert:
        """Update an alert's status, assignment, and disposition notes."""
        if assigned_to:
            self.repo.assign_alert(alert_id, assigned_to=assigned_to, actor=actor)

        return self.repo.update_alert_status(
            alert_id=alert_id,
            new_status=new_status,
            actor=actor,
            reason=disposition_reason,
        )

    def escalate_alerts_to_case(
        self,
        alert_ids: Sequence[str],
        title: str,
        summary: str = "",
        severity: str = "medium",
        analyst: str = "analyst",
    ) -> Case:
        """Escalate one or more alerts into an incident investigation case.

        Transitions all attached alerts into 'investigating' status and records
        the case linkage in each alert's audit history.
        """
        if not alert_ids:
            raise ValueError("At least one alert ID is required to escalate to a case.")

        clean_analyst = analyst.strip() if analyst and analyst.strip() else "analyst"

        # Create case with attached alerts
        case = self.repo.create_case(
            title=title,
            summary=summary,
            status="investigating",
            severity=severity,
            assigned_analyst=clean_analyst,
            alert_ids=alert_ids,
        )

        # Transition attached alerts to 'investigating' and log audit entry
        for aid in alert_ids:
            try:
                self.repo.update_alert_status(
                    alert_id=aid,
                    new_status="investigating",
                    actor=clean_analyst,
                    reason=f"Escalated to investigation case '{case.case_id}' ({case.title})",
                )
            except Exception:
                # If already in investigating status or transition occurs, continue
                pass

        return case

    def resolve_alert(
        self,
        alert_id: str,
        reason: str,
        actor: str = "analyst",
    ) -> Alert:
        """Mark an alert as resolved with documented justification."""
        if not reason or not reason.strip():
            raise ValueError("A documented resolution reason is required to resolve an alert.")
        return self.repo.update_alert_status(
            alert_id=alert_id,
            new_status="resolved",
            actor=actor,
            reason=reason.strip(),
        )

    def mark_false_positive(
        self,
        alert_id: str,
        reason: str,
        actor: str = "analyst",
    ) -> Alert:
        """Mark an alert as a false positive with tuning or investigative rationale."""
        if not reason or not reason.strip():
            raise ValueError("A documented reason is required when marking an alert as false positive.")
        return self.repo.update_alert_status(
            alert_id=alert_id,
            new_status="false_positive",
            actor=actor,
            reason=reason.strip(),
        )
