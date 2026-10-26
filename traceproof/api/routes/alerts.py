"""Alert queue, forensic evidence, and SOC lifecycle API endpoints."""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status

from traceproof.api.deps import (
    get_current_user_role,
    get_repo,
    get_triage_service,
    require_analyst_permission,
    UserRole,
)
from traceproof.api.schemas import (
    AlertAssignRequest,
    AlertDetailResponse,
    AlertHistoryItem,
    AlertListItem,
    AlertListResponse,
    AlertStatusUpdateRequest,
    AlertSummaryResponse,
    CaseBrief,
    SecurityEventItem,
)
from traceproof.models.case import AlertNotFoundError
from traceproof.models.soc import InvalidAlertStatusTransitionError
from traceproof.soc.triage import SOCTriageService
from traceproof.storage.repository import EventRepository

router = APIRouter(prefix="/alerts", tags=["Alerts"])


@router.get("/summary", response_model=AlertSummaryResponse)
def get_alerts_summary(repo: EventRepository = Depends(get_repo)) -> AlertSummaryResponse:
    """Return aggregated alert queue breakdown across lifecycle status, priority, and severity."""
    summary = repo.get_alert_summary()
    return AlertSummaryResponse(
        total_alerts=summary["total_alerts"],
        unassigned_alerts=summary["unassigned_alerts"],
        by_status=summary["by_status"],
        by_priority=summary["by_priority"],
        by_severity=summary["by_severity"],
        by_rule=summary["by_rule"],
    )


@router.get("", response_model=AlertListResponse)
def list_alerts(
    status: Optional[str] = Query(None, description="Filter by lifecycle status"),
    priority: Optional[str] = Query(None, description="Filter by operational priority (P1-P4)"),
    severity: Optional[str] = Query(None, description="Filter by detector severity"),
    rule_id: Optional[str] = Query(None, description="Filter by rule ID"),
    username: Optional[str] = Query(None, description="Filter by targeted username"),
    source_ip: Optional[str] = Query(None, description="Filter by source IP"),
    assigned_to: Optional[str] = Query(None, description="Filter by assigned analyst or 'unassigned'"),
    search: Optional[str] = Query(None, description="Keyword search across title, user, and IP"),
    sort_by: str = Query("triggered_at", description="Field to sort by"),
    sort_order: str = Query("DESC", description="Sort order: ASC or DESC"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    repo: EventRepository = Depends(get_repo),
) -> AlertListResponse:
    """List and multi-filter alerts in the SOC queue."""
    raw_alerts = repo.get_alerts(
        status=status,
        severity=severity,
        rule_id=rule_id,
        username=username,
        source_ip=source_ip,
        assigned_to=assigned_to,
        priority=priority,
        sort_by=sort_by,
        sort_order=sort_order,
    )

    if search:
        s_lower = search.strip().lower()
        raw_alerts = [
            a
            for a in raw_alerts
            if s_lower in a.title.lower()
            or s_lower in a.username.lower()
            or s_lower in a.source_ip.lower()
            or s_lower in a.rule_id.lower()
            or s_lower in a.alert_id.lower()
        ]

    total_count = len(raw_alerts)
    paginated = raw_alerts[offset : offset + limit]

    items: List[AlertListItem] = [
        AlertListItem(
            alert_id=a.alert_id,
            rule_id=a.rule_id,
            rule_name=a.rule_name,
            title=a.title,
            severity=a.severity,
            priority=a.priority or "P3",
            priority_reason=a.priority_reason,
            status=a.status,
            username=a.username,
            source_ip=a.source_ip,
            assigned_to=a.assigned_to,
            triggered_at=a.triggered_at.isoformat(),
            updated_at=(a.updated_at or a.triggered_at).isoformat(),
            observed_failures_count=a.observed_failures_count,
            supporting_events_count=len(a.supporting_event_ids),
        )
        for a in paginated
    ]

    return AlertListResponse(
        alerts=items,
        total_count=total_count,
        limit=limit,
        offset=offset,
    )


@router.get("/{alert_id}", response_model=AlertDetailResponse)
def get_alert_detail(
    alert_id: str,
    role: UserRole = Depends(get_current_user_role),
    repo: EventRepository = Depends(get_repo),
) -> AlertDetailResponse:
    """Retrieve complete alert details with supporting events, audit history, and linked cases."""
    alert = repo.get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{alert_id}' not found.",
        )

    # Correlated events
    events = repo.get_alert_supporting_events(alert_id)
    event_items = [
        SecurityEventItem(
            event_id=e.event_id,
            timestamp=e.timestamp.isoformat(),
            event_type=e.event_type,
            action=e.action,
            status=e.status,
            user=e.user,
            source_ip=e.source_ip,
            destination_ip=e.destination_ip,
            source_port=e.source_port,
            destination_port=e.destination_port,
            severity=e.severity,
            details=e.details,
            raw_event=e.raw_event,
        )
        for e in events
    ]

    # Audit history
    history_entries = repo.get_alert_history(alert_id)
    history_items = [
        AlertHistoryItem(
            history_id=str(h.history_id) if h.history_id is not None else "0",
            alert_id=h.alert_id,
            action=h.action,
            field_changed=h.field_name,
            old_value=h.previous_value,
            new_value=h.new_value,
            actor=h.actor,
            reason=h.reason,
            created_at=h.timestamp.isoformat(),
        )
        for h in history_entries
    ]

    # Linked cases (strictly isolate private operational cases from public/viewer requests)
    classification_filter = "demo" if role in (UserRole.PUBLIC, UserRole.VIEWER) else None
    all_cases = repo.list_cases(classification=classification_filter)
    linked_cases = [
        CaseBrief(
            case_id=c.case_id,
            title=c.title,
            status=c.status,
            severity=c.severity,
            created_at=c.created_at.isoformat(),
        )
        for c in all_cases
        if alert_id in c.alert_ids
    ]

    return AlertDetailResponse(
        alert_id=alert.alert_id,
        rule_id=alert.rule_id,
        rule_name=alert.rule_name,
        title=alert.title,
        severity=alert.severity,
        priority=alert.priority or "P3",
        priority_reason=alert.priority_reason,
        status=alert.status,
        description=alert.description,
        explanation=alert.explanation,
        username=alert.username,
        source_ip=alert.source_ip,
        triggered_at=alert.triggered_at.isoformat(),
        updated_at=(alert.updated_at or alert.triggered_at).isoformat(),
        assigned_to=alert.assigned_to,
        disposition_reason=alert.disposition_reason,
        observed_time_window=alert.observed_time_window,
        configured_thresholds=alert.configured_thresholds,
        observed_failures_count=alert.observed_failures_count,
        recommended_action=alert.recommended_action,
        fingerprint=alert.fingerprint,
        supporting_event_ids=list(alert.supporting_event_ids),
        supporting_events=event_items,
        history=history_items,
        linked_cases=linked_cases,
    )


@router.patch("/{alert_id}/status", response_model=AlertDetailResponse)
def update_alert_status(
    alert_id: str,
    payload: AlertStatusUpdateRequest,
    _role: UserRole = Depends(require_analyst_permission),
    triage: SOCTriageService = Depends(get_triage_service),
    repo: EventRepository = Depends(get_repo),
) -> AlertDetailResponse:
    """Transition alert lifecycle state with validated state machine and audit reason."""
    try:
        repo.update_alert_status(
            alert_id=alert_id,
            new_status=payload.status,
            actor=payload.analyst or "analyst",
            reason=payload.reason,
        )
    except AlertNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{alert_id}' not found.",
        )
    except InvalidAlertStatusTransitionError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )

    return get_alert_detail(alert_id, role=_role, repo=repo)


@router.patch("/{alert_id}/assign", response_model=AlertDetailResponse)
def assign_alert(
    alert_id: str,
    payload: AlertAssignRequest,
    _role: UserRole = Depends(require_analyst_permission),
    repo: EventRepository = Depends(get_repo),
) -> AlertDetailResponse:
    """Assign alert to analyst (auto-transitions 'new' status to 'triaged')."""
    try:
        repo.assign_alert(
            alert_id=alert_id,
            assigned_to=payload.assigned_to,
            actor=payload.actor or "lead",
            reason=payload.reason,
        )
    except AlertNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{alert_id}' not found.",
        )

    return get_alert_detail(alert_id, role=_role, repo=repo)


@router.get("/{alert_id}/history", response_model=List[AlertHistoryItem])
def get_alert_history(
    alert_id: str,
    repo: EventRepository = Depends(get_repo),
) -> List[AlertHistoryItem]:
    """Retrieve full append-only audit trail for an alert."""
    alert = repo.get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{alert_id}' not found.",
        )

    history = repo.get_alert_history(alert_id)
    return [
        AlertHistoryItem(
            history_id=str(h.history_id) if h.history_id is not None else "0",
            alert_id=h.alert_id,
            action=h.action,
            field_changed=h.field_name,
            old_value=h.previous_value,
            new_value=h.new_value,
            actor=h.actor,
            reason=h.reason,
            created_at=h.timestamp.isoformat(),
        )
        for h in history
    ]
