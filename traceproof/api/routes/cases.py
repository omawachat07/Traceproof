"""Incident case management, timeline correlation, and reporting API endpoints."""

import json
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status

from traceproof.api.deps import (
    get_current_user_role,
    get_repo,
    get_report_generator,
    get_timeline_service,
    require_analyst_permission,
    UserRole,
)
from traceproof.api.schemas import (
    AlertListItem,
    CaseAttachAlertsRequest,
    CaseCreateRequest,
    CaseDetailResponse,
    CaseItem,
    CaseNoteCreateRequest,
    CaseNoteItem,
    CaseReportResponse,
    CaseStatusUpdateRequest,
    CaseSummaryUpdateRequest,
    CaseTimelineResponse,
    TimelineEventItem,
)
from traceproof.investigation.reporting import IncidentReportGenerator
from traceproof.investigation.timeline import TimelineService
from traceproof.models.case import (
    AlertNotFoundError,
    CaseNotFoundError,
    EmptyNoteError,
    InvalidCaseStatusError,
)
from traceproof.storage.repository import EventRepository

router = APIRouter(prefix="/cases", tags=["Cases"])


def _to_case_item(case, repo: EventRepository) -> CaseItem:
    notes = repo.get_case_notes(case.case_id)
    analyst_name = getattr(case, "assigned_analyst", getattr(case, "analyst", "analyst"))
    classification = getattr(case, "classification", "demo")
    return CaseItem(
        case_id=case.case_id,
        title=case.title,
        summary=case.summary,
        status=case.status,
        severity=case.severity,
        analyst=analyst_name,
        created_at=case.created_at.isoformat(),
        updated_at=case.updated_at.isoformat(),
        alert_ids=list(case.alert_ids),
        alert_count=len(case.alert_ids),
        notes_count=len(notes),
        classification=classification,
    )


@router.get("", response_model=List[CaseItem])
def list_cases(
    status: Optional[str] = Query(None, description="Filter by case status: open, investigating, resolved, closed"),
    role: UserRole = Depends(get_current_user_role),
    repo: EventRepository = Depends(get_repo),
) -> List[CaseItem]:
    """List investigation cases with optional status filter."""
    classification_filter = "demo" if role in (UserRole.PUBLIC, UserRole.VIEWER) else None
    cases = repo.list_cases(status=status, classification=classification_filter)
    return [_to_case_item(c, repo) for c in cases]


@router.post("", response_model=CaseItem, status_code=status.HTTP_201_CREATED)
def create_case(
    payload: CaseCreateRequest,
    _role: UserRole = Depends(require_analyst_permission),
    repo: EventRepository = Depends(get_repo),
) -> CaseItem:
    """Create a new incident investigation case and optionally attach initial alerts."""
    try:
        case = repo.create_case(
            title=payload.title,
            summary=payload.summary,
            alert_ids=payload.alert_ids,
            assigned_analyst=payload.analyst or "analyst",
            severity=payload.severity or "medium",
            classification=payload.classification or "demo",
        )
    except AlertNotFoundError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    return _to_case_item(case, repo)


@router.get("/{case_id}", response_model=CaseDetailResponse)
def get_case(
    case_id: str,
    role: UserRole = Depends(get_current_user_role),
    repo: EventRepository = Depends(get_repo),
) -> CaseDetailResponse:
    """Retrieve full incident case details, attached alerts, and analyst notes."""
    case = repo.get_case(case_id)
    if not case:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case '{case_id}' not found.")

    if role in (UserRole.PUBLIC, UserRole.VIEWER) and getattr(case, "classification", "demo") == "private":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case '{case_id}' not found.")

    case_item = _to_case_item(case, repo)

    # Fetch alerts attached to this case
    alerts_data: List[AlertListItem] = []
    for aid in case.alert_ids:
        a = repo.get_alert_by_id(aid)
        if a:
            alerts_data.append(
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
            )

    notes = repo.get_case_notes(case_id)
    note_items = [
        CaseNoteItem(
            note_id=n.note_id,
            case_id=n.case_id,
            analyst=n.analyst,
            content=n.content,
            created_at=n.created_at.isoformat(),
        )
        for n in notes
    ]

    return CaseDetailResponse(
        case=case_item,
        alerts=alerts_data,
        notes=note_items,
    )


@router.patch("/{case_id}/status", response_model=CaseItem)
def update_case_status(
    case_id: str,
    payload: CaseStatusUpdateRequest,
    _role: UserRole = Depends(require_analyst_permission),
    repo: EventRepository = Depends(get_repo),
) -> CaseItem:
    """Update case status: open, investigating, resolved, closed."""
    try:
        case = repo.update_case(case_id, status=payload.status)
    except CaseNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case '{case_id}' not found.")
    except InvalidCaseStatusError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    return _to_case_item(case, repo)


@router.patch("/{case_id}/summary", response_model=CaseItem)
def update_case_summary(
    case_id: str,
    payload: CaseSummaryUpdateRequest,
    _role: UserRole = Depends(require_analyst_permission),
    repo: EventRepository = Depends(get_repo),
) -> CaseItem:
    """Update investigation case summary."""
    try:
        case = repo.update_case(case_id, summary=payload.summary)
    except CaseNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case '{case_id}' not found.")

    return _to_case_item(case, repo)


@router.post("/{case_id}/alerts", response_model=CaseDetailResponse)
def attach_alerts_to_case(
    case_id: str,
    payload: CaseAttachAlertsRequest,
    _role: UserRole = Depends(require_analyst_permission),
    repo: EventRepository = Depends(get_repo),
) -> CaseDetailResponse:
    """Attach one or more alerts to a case."""
    case = repo.get_case(case_id)
    if not case:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case '{case_id}' not found.")

    for aid in payload.alert_ids:
        try:
            repo.attach_alert_to_case(case_id, aid)
        except AlertNotFoundError as e:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))

    return get_case(case_id, role=_role, repo=repo)


@router.get("/{case_id}/timeline", response_model=CaseTimelineResponse)
def get_case_timeline(
    case_id: str,
    role: UserRole = Depends(get_current_user_role),
    repo: EventRepository = Depends(get_repo),
    timeline_svc: TimelineService = Depends(get_timeline_service),
) -> CaseTimelineResponse:
    """Retrieve chronological evidence timeline across all attached alerts."""
    case = repo.get_case(case_id)
    if not case:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case '{case_id}' not found.")
    if role in (UserRole.PUBLIC, UserRole.VIEWER) and getattr(case, "classification", "demo") == "private":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case '{case_id}' not found.")

    try:
        timeline = timeline_svc.build_case_timeline(case_id)
    except CaseNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case '{case_id}' not found.")

    events_data = [
        TimelineEventItem(
            event_id=ev.event_id,
            timestamp=ev.timestamp.isoformat(),
            event_type=ev.event_type,
            action=ev.action,
            status=ev.status,
            user=ev.user,
            source_ip=ev.source_ip,
            destination_ip=ev.destination_ip,
            source_port=ev.source_port,
            destination_port=ev.destination_port,
            severity=ev.severity,
            details=ev.details,
            linked_alert_ids=list(ev.related_alert_ids),
            linked_rule_ids=[],
        )
        for ev in timeline.events
    ]

    return CaseTimelineResponse(
        case_id=case_id,
        total_events=timeline.total_events,
        events=events_data,
    )


@router.get("/{case_id}/notes", response_model=List[CaseNoteItem])
def get_case_notes(
    case_id: str,
    role: UserRole = Depends(get_current_user_role),
    repo: EventRepository = Depends(get_repo),
) -> List[CaseNoteItem]:
    """Get all analyst notes for a case."""
    case = repo.get_case(case_id)
    if not case:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case '{case_id}' not found.")
    if role in (UserRole.PUBLIC, UserRole.VIEWER) and getattr(case, "classification", "demo") == "private":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case '{case_id}' not found.")

    notes = repo.get_case_notes(case_id)
    return [
        CaseNoteItem(
            note_id=n.note_id,
            case_id=n.case_id,
            analyst=n.analyst,
            content=n.content,
            created_at=n.created_at.isoformat(),
        )
        for n in notes
    ]


@router.post("/{case_id}/notes", response_model=CaseNoteItem, status_code=status.HTTP_201_CREATED)
def add_case_note(
    case_id: str,
    payload: CaseNoteCreateRequest,
    _role: UserRole = Depends(require_analyst_permission),
    repo: EventRepository = Depends(get_repo),
) -> CaseNoteItem:
    """Append an analyst note to an investigation case."""
    try:
        note = repo.add_case_note(
            case_id=case_id,
            content=payload.content,
            analyst=payload.analyst or "analyst",
        )
    except CaseNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case '{case_id}' not found.")
    except EmptyNoteError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    return CaseNoteItem(
        note_id=note.note_id,
        case_id=note.case_id,
        analyst=note.analyst,
        content=note.content,
        created_at=note.created_at.isoformat(),
    )


@router.get("/{case_id}/report", response_model=CaseReportResponse)
def export_case_report(
    case_id: str,
    format: str = Query("markdown", pattern="^(markdown|json)$"),
    download: bool = Query(False),
    role: UserRole = Depends(get_current_user_role),
    repo: EventRepository = Depends(get_repo),
    reporter: IncidentReportGenerator = Depends(get_report_generator),
) -> Response:
    """Generate and return or download an incident report in Markdown or JSON format."""
    case = repo.get_case(case_id)
    if not case:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case '{case_id}' not found.")
    if role in (UserRole.PUBLIC, UserRole.VIEWER) and getattr(case, "classification", "demo") == "private":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case '{case_id}' not found.")

    try:
        if format == "markdown":
            content = reporter.generate_markdown_report(case_id)
            filename = f"incident_report_{case_id}.md"
            media_type = "text/markdown"
        else:
            json_dict = reporter.generate_json_report(case_id)
            content = json.dumps(json_dict, indent=2)
            filename = f"incident_report_{case_id}.json"
            media_type = "application/json"
    except CaseNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case '{case_id}' not found.")

    if download:
        return Response(
            content=content,
            media_type=media_type,
            headers={"Content-Disposition": f"attachment; filename={filename}"},
        )

    return CaseReportResponse(
        case_id=case_id,
        format=format,
        filename=filename,
        content=content,
    )
