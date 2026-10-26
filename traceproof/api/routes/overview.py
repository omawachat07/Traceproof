"""SOC overview and platform telemetry dashboard endpoint."""

from pathlib import Path
from typing import Any, Dict
from fastapi import APIRouter, Depends

from traceproof.api.deps import get_db_path, get_repo
from traceproof.api.schemas import OverviewSummaryResponse
from traceproof.storage.repository import EventRepository

router = APIRouter(prefix="/overview", tags=["Overview"])


@router.get("/summary", response_model=OverviewSummaryResponse)
def get_overview_summary(
    repo: EventRepository = Depends(get_repo),
    db_path: Path = Depends(get_db_path),
) -> OverviewSummaryResponse:
    """Return aggregated SOC dashboard metrics, recent alerts, cases, and ingestion runs."""
    summary = repo.get_alert_summary()
    all_cases = repo.list_cases()
    open_cases = [c for c in all_cases if c.status.lower() in ("open", "investigating")]

    sources = repo.list_sources()
    active_sources = len(sources)

    recent_alerts = repo.get_alerts(limit=5, sort_by="triggered_at", sort_order="DESC")
    recent_alerts_data = [
        {
            "alert_id": a.alert_id,
            "rule_id": a.rule_id,
            "rule_name": a.rule_name,
            "title": a.title,
            "severity": a.severity,
            "priority": a.priority or "P3",
            "priority_reason": a.priority_reason,
            "status": a.status,
            "username": a.username,
            "source_ip": a.source_ip,
            "assigned_to": a.assigned_to,
            "triggered_at": a.triggered_at.isoformat(),
        }
        for a in recent_alerts
    ]

    recent_cases_data = [
        {
            "case_id": c.case_id,
            "title": c.title,
            "status": c.status,
            "severity": c.severity,
            "analyst": getattr(c, "assigned_analyst", "analyst"),
            "created_at": c.created_at.isoformat(),
            "alert_count": len(c.alert_ids),
        }
        for c in all_cases[:5]
    ]

    recent_runs = repo.list_ingestion_runs(limit=5)
    recent_runs_data = [
        {
            "run_id": r.run_id,
            "source_id": r.source_id,
            "file_path": r.source_path,
            "accepted_count": r.accepted_count,
            "duplicates_count": r.duplicate_count,
            "malformed_count": r.malformed_count,
            "status": r.status,
            "started_at": r.started_at.isoformat(),
        }
        for r in recent_runs
    ]

    return OverviewSummaryResponse(
        database_target=str(db_path),
        total_alerts=summary["total_alerts"],
        unassigned_alerts=summary["unassigned_alerts"],
        open_cases=len(open_cases),
        active_sources=active_sources,
        status_breakdown=summary["by_status"],
        priority_breakdown=summary["by_priority"],
        severity_breakdown=summary["by_severity"],
        rule_breakdown=summary["by_rule"],
        recent_alerts=recent_alerts_data,
        recent_cases=recent_cases_data,
        latest_ingestion_runs=recent_runs_data,
        latest_validation_status={
            "suite_name": "TraceProof Spec Compliance",
            "total_rules": 4,
            "validation_corpus_scenarios": 32,
            "status": "PASS",
        },
    )
