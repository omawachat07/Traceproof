/**
 * TraceProof API TypeScript Definitions
 * Strictly typed interfaces matching FastAPI backend schemas.
 */

export interface HealthResponse {
  status: string;
  version: string;
  database_target: string;
  timestamp: string;
}

export interface OverviewSummaryResponse {
  database_target: string;
  total_alerts: number;
  unassigned_alerts: number;
  open_cases: number;
  active_sources: number;
  status_breakdown: Record<string, number>;
  priority_breakdown: Record<string, number>;
  severity_breakdown: Record<string, number>;
  rule_breakdown: Record<string, number>;
  recent_alerts: AlertListItem[];
  recent_cases: {
    case_id: string;
    title: string;
    status: string;
    severity: string;
    analyst: string;
    created_at: string;
    alert_count: number;
  }[];
  latest_ingestion_runs: {
    run_id: string;
    source_id: string | null;
    file_path: string;
    accepted_count: number;
    duplicates_count: number;
    malformed_count: number;
    status: string;
    started_at: string;
  }[];
  latest_validation_status?: {
    suite_name: string;
    total_rules: number;
    validation_corpus_scenarios: number;
    passed_scenarios?: number;
    failed_scenarios?: number;
    status: string;
    precision?: number;
    recall?: number;
    f1_score?: number;
    benchmark_duration_ms?: number;
  };
}

// In TS, replace 'int' with 'number'
export interface AlertSummaryResponse {
  total_alerts: number;
  unassigned_alerts: number;
  by_status: Record<string, number>;
  by_priority: Record<string, number>;
  by_severity: Record<string, number>;
  by_rule: Record<string, number>;
}

export interface AlertListItem {
  alert_id: string;
  rule_id: string;
  rule_name: string;
  title: string;
  severity: 'high' | 'medium' | 'low' | string;
  priority: 'P1' | 'P2' | 'P3' | 'P4' | string;
  priority_reason?: string;
  status: 'new' | 'triaged' | 'investigating' | 'escalated' | 'resolved' | 'false_positive' | string;
  username: string;
  source_ip: string | null;
  assigned_to?: string | null;
  triggered_at: string;
  updated_at: string;
  observed_failures_count: number;
  supporting_events_count: number;
}

export interface AlertListResponse {
  alerts: AlertListItem[];
  total_count: number;
  limit: number;
  offset: number;
}

export interface SecurityEventItem {
  event_id: string;
  timestamp: string;
  event_type: string;
  action: string;
  status: string;
  user: string;
  source_ip: string | null;
  destination_ip?: string | null;
  source_port?: number | null;
  destination_port?: number | null;
  severity: string;
  details: Record<string, any>;
  raw_event?: Record<string, any> | null;
}

export interface AlertHistoryItem {
  history_id: string;
  alert_id: string;
  action: string;
  field_changed?: string | null;
  old_value?: string | null;
  new_value?: string | null;
  actor: string;
  reason?: string | null;
  created_at: string;
}

export interface CaseBrief {
  case_id: string;
  title: string;
  status: string;
  severity: string;
  created_at: string;
}

export interface AlertDetailResponse {
  alert_id: string;
  rule_id: string;
  rule_name: string;
  title: string;
  severity: string;
  priority: string;
  priority_reason?: string | null;
  status: string;
  description: string;
  explanation: string;
  username: string;
  source_ip: string | null;
  triggered_at: string;
  updated_at: string;
  assigned_to?: string | null;
  disposition_reason?: string | null;
  observed_time_window: Record<string, any>;
  configured_thresholds: Record<string, any>;
  observed_failures_count: number;
  recommended_action: string;
  fingerprint: string;
  supporting_event_ids: string[];
  supporting_events: SecurityEventItem[];
  history: AlertHistoryItem[];
  linked_cases: CaseBrief[];
}

export interface AlertStatusUpdateRequest {
  status: string;
  analyst?: string;
  reason?: string;
}

export interface AlertAssignRequest {
  assigned_to: string;
  actor?: string;
  reason?: string;
}

export interface CaseCreateRequest {
  title: string;
  summary?: string;
  alert_ids?: string[];
  analyst?: string;
  severity?: string;
}

export interface CaseStatusUpdateRequest {
  status: string;
  analyst?: string;
}

export interface CaseSummaryUpdateRequest {
  summary: string;
  analyst?: string;
}

export interface CaseAttachAlertsRequest {
  alert_ids: string[];
  analyst?: string;
}

export interface CaseNoteCreateRequest {
  content: string;
  analyst?: string;
}

export interface CaseNoteItem {
  note_id: string;
  case_id: string;
  analyst: string;
  content: string;
  created_at: string;
}

export interface TimelineEventItem {
  event_id: string;
  timestamp: string;
  event_type: string;
  action: string;
  status: string;
  user: string;
  source_ip: string | null;
  destination_ip?: string | null;
  source_port?: number | null;
  destination_port?: number | null;
  severity: string;
  details: Record<string, any>;
  linked_alert_ids: string[];
  linked_rule_ids: string[];
}

export interface CaseTimelineResponse {
  case_id: string;
  total_events: number;
  events: TimelineEventItem[];
}

export interface CaseItem {
  case_id: string;
  title: string;
  summary: string;
  status: 'open' | 'investigating' | 'resolved' | 'closed' | string;
  severity: string;
  analyst: string;
  created_at: string;
  updated_at: string;
  alert_ids: string[];
  alert_count: number;
  notes_count: number;
}

export interface CaseDetailResponse {
  case: CaseItem;
  alerts: AlertListItem[];
  notes: CaseNoteItem[];
}

export interface CaseReportResponse {
  case_id: string;
  format: string;
  filename: string;
  content: string;
}

export interface RuleCatalogueItem {
  rule_id: string;
  rule_name: string;
  severity: string;
  mitre_attack_id: string;
  mitre_technique_name: string;
  target_scope: string;
  description: string;
  purpose: string;
  default_thresholds: Record<string, any>;
  required_fields: string[];
  explanation_template: string;
}

export interface ScenarioResultItem {
  scenario_id: string;
  rule_id: string;
  category: string;
  description: string;
  passed: boolean;
  expected_rule_ids: string[];
  actual_rule_ids: string[];
  missed_detections: string[];
  unexpected_alerts: string[];
  explanation: string;
}

export interface RuleMetricsItem {
  rule_id: string;
  rule_name: string;
  true_positives: number;
  false_positives: number;
  false_negatives: number;
  true_negatives: number;
  precision: number | null;
  recall: number | null;
  f1_score: number | null;
  total_scenarios: number;
}

export interface ValidationSuiteResponse {
  report_id: string;
  timestamp: string;
  overall_passed: boolean;
  total_scenarios: number;
  passed_scenarios: number;
  failed_scenarios: number;
  total_events: number;
  valid_events: number;
  dropped_events: number;
  benchmark_duration_ms: number;
  events_per_second: number;
  rule_metrics: RuleMetricsItem[];
  scenarios: ScenarioResultItem[];
  disclaimer: string;
}

export interface SourceRegisterRequest {
  source_id: string;
  source_name: string;
  source_type?: string;
  format?: string;
  description?: string;
}

export interface SourceItem {
  source_id: string;
  source_name: string;
  source_type: string;
  format: string;
  description?: string | null;
  most_recent_status: string;
  registered_at: string;
  last_ingested_at?: string | null;
}

export interface IngestionRunItem {
  run_id: string;
  source_id?: string | null;
  file_path: string;
  accepted_count: number;
  duplicates_count: number;
  malformed_count: number;
  status: string;
  error_message?: string | null;
  started_at: string;
  completed_at?: string | null;
  duration_ms?: number | null;
}

export interface IngestFileResponse {
  success: boolean;
  source_id: string;
  run_id: string;
  accepted_count: number;
  duplicates_count: number;
  malformed_count: number;
  alerts_generated: number;
  message: string;
}

export interface PlaybookStepItem {
  step_number: number;
  title: string;
  action_type: string;
  guidance: string;
  advisory_only: boolean;
  requires_human_approval: boolean;
}

export interface PlaybookItem {
  playbook_id: string;
  name: string;
  description: string;
  target_rules: string[];
  steps: PlaybookStepItem[];
}

export interface PlaybookSimulateRequest {
  alert_id: string;
  operator?: string;
  human_approved: boolean;
}

export interface PlaybookExecutionStepResultItem {
  step_number: number;
  title: string;
  action_type: string;
  simulated: boolean;
  live_action_prevented: boolean;
  guidance: string;
  status: string;
}

export interface PlaybookSimulateResponse {
  run_id: string;
  playbook_id: string;
  alert_id: string;
  operator: string;
  human_approved: boolean;
  status: string;
  step_results: PlaybookExecutionStepResultItem[];
  summary: string;
  safety_disclaimer: string;
}

export interface PlaybookRunHistoryItem {
  run_id: string;
  playbook_id: string;
  alert_id: string;
  operator: string;
  human_approved: boolean;
  status: string;
  summary: string;
  started_at: string;
  completed_at?: string | null;
}

// =============================================================================
// AUTHENTICATION & USER PROFILE
// =============================================================================

export interface UserProfile {
  user_id: string;
  username: string;
  email: string;
  display_name: string;
  role: 'analyst' | 'admin' | string;
  is_active: boolean;
  created_at: string;
  updated_at: string;
  requires_password_change?: boolean;
}

export type UserProfileResponse = UserProfile;

export interface AuthStatusResponse {
  authenticated: boolean;
  role: string;
  user: UserProfile | null;
  registration_enabled: boolean;
  requires_password_change?: boolean;
}

export interface BootstrapStatusResponse {
  has_bootstrap: boolean;
  username: string | null;
  must_change: boolean;
}

export interface CollectorActivityBucket {
  timestamp: string;
  count: number;
  windows_count: number;
}

export interface CollectorActivityResponse {
  total_events: number;
  total_windows_events: number;
  buckets: CollectorActivityBucket[];
}

export interface UserRegisterRequest {
  username: string;
  email: string;
  password: string;
  display_name?: string;
}

export interface UserLoginRequest {
  username_or_email: string;
  password: string;
}

export interface UserProfileUpdateRequest {
  display_name?: string;
  email?: string;
}

export interface PasswordChangeRequest {
  current_password: string;
  new_password: string;
}

export interface SessionItem {
  session_id: string;
  user_id: string;
  created_at: string;
  expires_at: string;
  last_activity_at: string;
  ip_address?: string | null;
  user_agent?: string | null;
  is_current: boolean;
}

// =============================================================================
// LOCAL OPERATING SYSTEM COLLECTOR
// =============================================================================

export interface CollectorChannelStatus {
  channel_name: string;
  display_name: string;
  accessible: boolean;
  status: 'HEALTHY' | 'PERMISSION_DENIED' | 'NOT_INSTALLED' | 'DISABLED' | 'NO_EVENTS' | 'ERROR' | string;
  event_ids?: string[];
  error?: string | null;
  description: string;
  last_record_id: number;
  events_collected: number;
  last_event_time?: string | null;
  remediation_guidance?: string | null;
  remediation_available?: boolean;
  remediation_action_id?: string | null;
}

export interface ChannelPermissionInfo {
  channel_name: string;
  action_id: string;
  display_name: string;
  target_group: string;
  requested_permission: string;
  permission_type: string;
  reason: string;
  impact: string;
  audit_prerequisites: string[];
  manual_instructions: string[];
  manual_command: string;
  rollback_instructions: string[];
  rollback_command: string;
  operating_mode?: 'local_monitoring' | 'public_demo';
  can_configure_permissions?: boolean;
  remediation_disabled_reason?: string | null;
  admin_initialized?: boolean;
  admin_must_change_password?: boolean;
  admin_setup_instructions?: string;
}

export interface PermissionTokenResponse {
  token: string;
  expires_in_seconds: number;
  channel_name: string;
  action_id: string;
  info: ChannelPermissionInfo;
  authorized_admin?: string;
}

export interface PermissionApplyResponse {
  success: boolean;
  cancelled?: boolean;
  channel_name: string;
  action_taken?: string;
  group_member?: boolean;
  channel_accessible?: boolean;
  channel_status?: string;
  message: string;
  audit_prerequisites?: string[];
  rollback_command?: string;
  rollback_instructions?: string[];
}

export interface CollectorStatusResponse {
  mode: string;
  operating_mode?: 'local_monitoring' | 'public_demo';
  can_configure_permissions?: boolean;
  remediation_disabled_reason?: string | null;
  is_windows: boolean;
  machine_name: string;
  is_local_machine: boolean;
  is_running: boolean;
  permission_status: 'granted' | 'partial' | 'denied';
  accessible_channels_count: number;
  total_channels_count: number;
  events_collected_total: number;
  alerts_generated_total: number;
  last_poll_timestamp?: string | null;
  last_event_timestamp?: string | null;
  channels: CollectorChannelStatus[];
  remediation_guidance?: string | null;
}
