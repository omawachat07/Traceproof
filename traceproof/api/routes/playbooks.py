"""Safe response playbooks and simulation execution API endpoints."""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status

from traceproof.api.deps import get_repo, require_analyst_permission, UserRole
from traceproof.api.schemas import (
    PlaybookExecutionStepResultItem,
    PlaybookItem,
    PlaybookRunHistoryItem,
    PlaybookSimulateRequest,
    PlaybookSimulateResponse,
    PlaybookStepItem,
)
from traceproof.models.case import AlertNotFoundError
from traceproof.soc.playbooks import PlaybookRegistry, simulate_playbook_execution
from traceproof.storage.repository import EventRepository

router = APIRouter(prefix="/playbooks", tags=["Playbooks"])


@router.get("", response_model=List[PlaybookItem])
def list_playbooks() -> List[PlaybookItem]:
    """List registered advisory response playbooks."""
    registry = PlaybookRegistry()
    playbooks = registry.list_playbooks()
    return [
        PlaybookItem(
            playbook_id=pb.playbook_id,
            name=pb.name,
            description=pb.description,
            target_rules=list(pb.triggering_rules),
            steps=[
                PlaybookStepItem(
                    step_number=s.step_number,
                    title=s.title,
                    action_type=s.action_type,
                    guidance=s.guidance,
                    advisory_only=True,
                    requires_human_approval=s.requires_approval,
                )
                for s in pb.steps
            ],
        )
        for pb in playbooks
    ]


@router.get("/runs", response_model=List[PlaybookRunHistoryItem])
def list_playbook_runs(
    limit: int = Query(50, ge=1, le=200),
    repo: EventRepository = Depends(get_repo),
) -> List[PlaybookRunHistoryItem]:
    """List historical simulated playbook runs from the database."""
    runs = repo.list_playbook_runs()[:limit]
    return [
        PlaybookRunHistoryItem(
            run_id=r.run_id,
            playbook_id=r.playbook_id,
            alert_id=r.alert_id,
            operator=r.analyst,
            human_approved=r.approved,
            status=r.status,
            summary=r.summary,
            started_at=r.executed_at.isoformat(),
            completed_at=r.executed_at.isoformat(),
        )
        for r in runs
    ]


@router.get("/{playbook_id}", response_model=PlaybookItem)
def get_playbook(playbook_id: str) -> PlaybookItem:
    """Retrieve details and ordered advisory steps for a playbook."""
    registry = PlaybookRegistry()
    pb = registry.get_playbook(playbook_id)
    if not pb:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Playbook '{playbook_id}' not found.",
        )

    return PlaybookItem(
        playbook_id=pb.playbook_id,
        name=pb.name,
        description=pb.description,
        target_rules=list(pb.triggering_rules),
        steps=[
            PlaybookStepItem(
                step_number=s.step_number,
                title=s.title,
                action_type=s.action_type,
                guidance=s.guidance,
                advisory_only=True,
                requires_human_approval=s.requires_approval,
            )
            for s in pb.steps
        ],
    )


@router.post("/{playbook_id}/simulate", response_model=PlaybookSimulateResponse)
def simulate_playbook(
    playbook_id: str,
    payload: PlaybookSimulateRequest,
    _role: UserRole = Depends(require_analyst_permission),
    repo: EventRepository = Depends(get_repo),
) -> PlaybookSimulateResponse:
    """Simulate execution of an advisory playbook for an alert.

    Strict Invariant: Requires human approval. Operates exclusively in advisory/simulation mode.
    Never executes live containment, terminates processes, or alters system configuration.
    """
    registry = PlaybookRegistry()
    pb = registry.get_playbook(playbook_id)
    if not pb:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Playbook '{playbook_id}' not found.",
        )

    if not payload.human_approved:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Playbook simulation requires explicit human approval ('human_approved=True').",
        )

    alert = repo.get_alert_by_id(payload.alert_id)
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{payload.alert_id}' not found.",
        )

    exec_result = simulate_playbook_execution(
        playbook=pb,
        alert=alert,
        analyst=payload.operator or "analyst",
        approved=payload.human_approved,
    )

    # Persist simulation run telemetry to database
    repo.record_playbook_run(exec_result)

    step_results = [
        PlaybookExecutionStepResultItem(
            step_number=st["step_number"] if isinstance(st, dict) else st.step_number,
            title=st["title"] if isinstance(st, dict) else st.title,
            action_type=st["action_type"] if isinstance(st, dict) else st.action_type,
            simulated=st.get("simulated", True) if isinstance(st, dict) else st.simulated,
            live_action_prevented=st.get("live_execution_prevented", True) if isinstance(st, dict) else True,
            guidance=st.get("advisory_notes", "") if isinstance(st, dict) else getattr(st, "guidance", ""),
            status=st["status"] if isinstance(st, dict) else st.status,
        )
        for st in exec_result.simulated_actions
    ]

    return PlaybookSimulateResponse(
        run_id=exec_result.run_id,
        playbook_id=exec_result.playbook_id,
        alert_id=exec_result.alert_id,
        operator=exec_result.analyst,
        human_approved=exec_result.approved,
        status=exec_result.status.upper(),
        step_results=step_results,
        summary=exec_result.summary,
        safety_disclaimer=(
            "Advisory playbook simulated successfully and recorded in audit log. "
            "Zero live system modifications executed."
        ),
    )
