"""Pydantic schemas for TraceProof REST API."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


# =============================================================================
# HEALTH & OVERVIEW
# =============================================================================

class HealthResponse(BaseModel):
    status: str
    version: str
    database_target: str
    timestamp: str


class OverviewSummaryResponse(BaseModel):
    database_target: str
    total_alerts: int
    unassigned_alerts: int
    open_cases: int
    active_sources: int
    status_breakdown: Dict[str, int]
    priority_breakdown: Dict[str, int]
    severity_breakdown: Dict[str, int]
    rule_breakdown: Dict[str, int]
    recent_alerts: List[Dict[str, Any]]
    recent_cases: List[Dict[str, Any]]
    latest_ingestion_runs: List[Dict[str, Any]]
    latest_validation_status: Optional[Dict[str, Any]] = None


# =============================================================================
# ALERTS & AUDIT
# =============================================================================

class AlertSummaryResponse(BaseModel):
    total_alerts: int
    unassigned_alerts: int
    by_status: Dict[str, int]
    by_priority: Dict[str, int]
    by_severity: Dict[str, int]
    by_rule: Dict[str, int]


class AlertListItem(BaseModel):
    alert_id: str
    rule_id: str
    rule_name: str
    title: str
    severity: str
    priority: str
    priority_reason: Optional[str] = None
    status: str
    username: str
    source_ip: Optional[str] = None
    assigned_to: Optional[str] = None
    triggered_at: str
    updated_at: str
    observed_failures_count: int
    supporting_events_count: int


class AlertListResponse(BaseModel):
    alerts: List[AlertListItem]
    total_count: int
    limit: int
    offset: int


class SecurityEventItem(BaseModel):
    event_id: str
    timestamp: str
    event_type: str
    action: str
    status: str
    user: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    severity: str
    details: Dict[str, Any]
    raw_event: Optional[Dict[str, Any]] = None


class AlertHistoryItem(BaseModel):
    history_id: str
    alert_id: str
    action: str
    field_changed: Optional[str] = None
    old_value: Optional[str] = None
    new_value: Optional[str] = None
    actor: str
    reason: Optional[str] = None
    created_at: str


class CaseBrief(BaseModel):
    case_id: str
    title: str
    status: str
    severity: str
    created_at: str


class AlertDetailResponse(BaseModel):
    alert_id: str
    rule_id: str
    rule_name: str
    title: str
    severity: str
    priority: str
    priority_reason: Optional[str] = None
    status: str
    description: str
    explanation: str
    username: str
    source_ip: Optional[str] = None
    triggered_at: str
    updated_at: str
    assigned_to: Optional[str] = None
    disposition_reason: Optional[str] = None
    observed_time_window: Dict[str, Any]
    configured_thresholds: Dict[str, Any]
    observed_failures_count: int
    recommended_action: str
    fingerprint: str
    supporting_event_ids: List[str]
    supporting_events: List[SecurityEventItem]
    history: List[AlertHistoryItem]
    linked_cases: List[CaseBrief]


class AlertStatusUpdateRequest(BaseModel):
    status: str
    analyst: Optional[str] = "analyst"
    reason: Optional[str] = None


class AlertAssignRequest(BaseModel):
    assigned_to: str
    actor: Optional[str] = "lead"
    reason: Optional[str] = None


# =============================================================================
# CASES & TIMELINE
# =============================================================================

class CaseCreateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    summary: str = Field(default="", max_length=5000)
    alert_ids: List[str] = Field(default_factory=list)
    analyst: Optional[str] = Field(default="analyst", max_length=100)
    severity: Optional[str] = Field(default="medium", max_length=20)
    classification: Optional[str] = Field(default="demo", max_length=20)


class CaseStatusUpdateRequest(BaseModel):
    status: str = Field(..., max_length=50)
    analyst: Optional[str] = Field(default="analyst", max_length=100)


class CaseSummaryUpdateRequest(BaseModel):
    summary: str = Field(..., max_length=5000)
    analyst: Optional[str] = Field(default="analyst", max_length=100)


class CaseAttachAlertsRequest(BaseModel):
    alert_ids: List[str]
    analyst: Optional[str] = Field(default="analyst", max_length=100)


class CaseNoteCreateRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=10000)
    analyst: Optional[str] = Field(default="analyst", max_length=100)


class CaseNoteItem(BaseModel):
    note_id: str
    case_id: str
    analyst: str
    content: str
    created_at: str


class TimelineEventItem(BaseModel):
    event_id: str
    timestamp: str
    event_type: str
    action: str
    status: str
    user: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    severity: str
    details: Dict[str, Any]
    linked_alert_ids: List[str]
    linked_rule_ids: List[str]


class CaseTimelineResponse(BaseModel):
    case_id: str
    total_events: int
    events: List[TimelineEventItem]


class CaseItem(BaseModel):
    case_id: str
    title: str
    summary: str
    status: str
    severity: str
    analyst: str
    created_at: str
    updated_at: str
    alert_ids: List[str]
    alert_count: int
    notes_count: int
    classification: Optional[str] = "demo"


class CaseDetailResponse(BaseModel):
    case: CaseItem
    alerts: List[AlertListItem]
    notes: List[CaseNoteItem]


class CaseReportResponse(BaseModel):
    case_id: str
    format: str
    filename: str
    content: str


# =============================================================================
# DETECTION CATALOGUE & VALIDATION
# =============================================================================

class RuleCatalogueItem(BaseModel):
    rule_id: str
    rule_name: str
    severity: str
    mitre_attack_id: str
    mitre_technique_name: str
    target_scope: str
    description: str
    purpose: str
    default_thresholds: Dict[str, Any]
    required_fields: List[str]
    explanation_template: str


class ValidationRunRequest(BaseModel):
    rule_filter: Optional[str] = None


class ScenarioResultItem(BaseModel):
    scenario_id: str
    rule_id: str
    category: str
    description: str
    passed: bool
    expected_rule_ids: List[str]
    actual_rule_ids: List[str]
    missed_detections: List[str]
    unexpected_alerts: List[str]
    explanation: str


class RuleMetricsItem(BaseModel):
    rule_id: str
    rule_name: str
    true_positives: int
    false_positives: int
    false_negatives: int
    true_negatives: int
    precision: Optional[float] = None
    recall: Optional[float] = None
    f1_score: Optional[float] = None
    total_scenarios: int


class ValidationSuiteResponse(BaseModel):
    report_id: str
    timestamp: str
    overall_passed: bool
    total_scenarios: int
    passed_scenarios: int
    failed_scenarios: int
    total_events: int
    valid_events: int
    dropped_events: int
    benchmark_duration_ms: float
    events_per_second: float
    rule_metrics: List[RuleMetricsItem]
    scenarios: List[ScenarioResultItem]
    disclaimer: str


# =============================================================================
# SOURCES & INGESTION HEALTH
# =============================================================================

class SourceRegisterRequest(BaseModel):
    source_id: str
    source_name: str
    source_type: str = "synthetic"
    format: str = "json"
    description: Optional[str] = None


class SourceItem(BaseModel):
    source_id: str
    source_name: str
    source_type: str
    format: str
    description: Optional[str] = None
    most_recent_status: str = "never_run"
    registered_at: str
    last_ingested_at: Optional[str] = None


class IngestionRunItem(BaseModel):
    run_id: str
    source_id: Optional[str] = None
    file_path: str
    accepted_count: int
    duplicates_count: int
    malformed_count: int
    status: str
    error_message: Optional[str] = None
    started_at: str
    completed_at: Optional[str] = None
    duration_ms: Optional[float] = None


class IngestFileResponse(BaseModel):
    success: bool
    source_id: str
    run_id: str
    accepted_count: int
    duplicates_count: int
    malformed_count: int
    alerts_generated: int
    message: str


# =============================================================================
# PLAYBOOKS
# =============================================================================

class PlaybookStepItem(BaseModel):
    step_number: int
    title: str
    action_type: str
    guidance: str
    advisory_only: bool
    requires_human_approval: bool


class PlaybookItem(BaseModel):
    playbook_id: str
    name: str
    description: str
    target_rules: List[str]
    steps: List[PlaybookStepItem]


class PlaybookSimulateRequest(BaseModel):
    alert_id: str
    operator: Optional[str] = "analyst"
    human_approved: bool = False


class PlaybookExecutionStepResultItem(BaseModel):
    step_number: int
    title: str
    action_type: str
    simulated: bool
    live_action_prevented: bool
    guidance: str
    status: str


class PlaybookSimulateResponse(BaseModel):
    run_id: str
    playbook_id: str
    alert_id: str
    operator: str
    human_approved: bool
    status: str
    step_results: List[PlaybookExecutionStepResultItem]
    summary: str
    safety_disclaimer: str


class PlaybookRunHistoryItem(BaseModel):
    run_id: str
    playbook_id: str
    alert_id: str
    operator: str
    human_approved: bool
    status: str
    summary: str
    started_at: str
    completed_at: Optional[str] = None


# =============================================================================
# AUTHENTICATION & USER PROFILE
# =============================================================================

class UserRegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=8, max_length=128)
    display_name: Optional[str] = Field(default=None, max_length=100)


class UserLoginRequest(BaseModel):
    username_or_email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


class UserProfileResponse(BaseModel):
    user_id: str
    username: str
    email: str
    display_name: str
    role: str
    is_active: bool
    created_at: str
    updated_at: str
    requires_password_change: bool = False


class UserProfileUpdateRequest(BaseModel):
    display_name: Optional[str] = Field(default=None, max_length=100)
    email: Optional[str] = Field(default=None, min_length=5, max_length=255)


class UserRoleUpdateRequest(BaseModel):
    role: str = Field(..., max_length=20)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


class SessionItem(BaseModel):
    session_id: str
    user_id: str
    created_at: str
    expires_at: str
    last_activity_at: str
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    is_current: bool = False


class BootstrapStatusResponse(BaseModel):
    has_bootstrap: bool
    username: Optional[str] = None
    must_change: bool = False


class AuthStatusResponse(BaseModel):
    authenticated: bool
    role: str
    user: Optional[UserProfileResponse] = None
    registration_enabled: bool = True
    requires_password_change: bool = False


# =============================================================================
# COLLECTOR PERMISSION SETUP
# =============================================================================

class ChannelPermissionTokenRequest(BaseModel):
    channel_name: str = Field(..., max_length=64)
    admin_username: Optional[str] = Field(default=None, max_length=64)
    admin_password: Optional[str] = Field(default=None, max_length=128)


class ChannelPermissionApplyRequest(BaseModel):
    channel_name: str = Field(..., max_length=64)
    confirmation_token: str = Field(..., min_length=16, max_length=64)


class ChannelPermissionCancelRequest(BaseModel):
    confirmation_token: str = Field(..., min_length=16, max_length=64)


