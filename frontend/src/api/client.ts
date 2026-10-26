/**
 * TraceProof Unified REST API Client
 */

import type {
  AlertAssignRequest,
  AlertDetailResponse,
  AlertHistoryItem,
  AlertListResponse,
  AlertStatusUpdateRequest,
  AlertSummaryResponse,
  CaseAttachAlertsRequest,
  CaseCreateRequest,
  CaseDetailResponse,
  CaseItem,
  CaseNoteCreateRequest,
  CaseNoteItem,
  CaseReportResponse,
  CaseTimelineResponse,
  HealthResponse,
  IngestFileResponse,
  IngestionRunItem,
  OverviewSummaryResponse,
  PlaybookItem,
  PlaybookRunHistoryItem,
  PlaybookSimulateRequest,
  PlaybookSimulateResponse,
  RuleCatalogueItem,
  SourceItem,
  SourceRegisterRequest,
  ValidationSuiteResponse,
} from './types';

const BASE_URL = import.meta.env.VITE_API_URL || '/api/v1';

export class ApiError extends Error {
  status: number;
  data: any;

  constructor(status: number, message: string, data?: any) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
  }
}

async function request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
  const url = `${BASE_URL}${endpoint}`;
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...(options.headers as Record<string, string>),
  };

  if (!(options.body instanceof FormData) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }

  const response = await fetch(url, {
    ...options,
    headers,
  });

  if (!response.ok) {
    let errorMessage = `API Error ${response.status}: ${response.statusText}`;
    let errorData = null;
    try {
      errorData = await response.json();
      if (errorData && errorData.detail) {
        errorMessage = typeof errorData.detail === 'string' ? errorData.detail : JSON.stringify(errorData.detail);
      }
    } catch {
      // Fallback to text
    }
    throw new ApiError(response.status, errorMessage, errorData);
  }

  // Handle blob or text if not application/json
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    return response.json();
  }
  return response.text() as unknown as T;
}

export const api = {
  // System Health
  async getHealth(): Promise<HealthResponse> {
    return request<HealthResponse>('/health');
  },

  // Overview
  async getOverviewSummary(): Promise<OverviewSummaryResponse> {
    return request<OverviewSummaryResponse>('/overview/summary');
  },

  // Alerts
  async getAlertSummary(): Promise<AlertSummaryResponse> {
    return request<AlertSummaryResponse>('/alerts/summary');
  },

  async listAlerts(params: {
    status?: string;
    priority?: string;
    severity?: string;
    rule_id?: string;
    username?: string;
    source_ip?: string;
    assigned_to?: string;
    search?: string;
    sort_by?: string;
    sort_order?: string;
    limit?: number;
    offset?: number;
  } = {}): Promise<AlertListResponse> {
    const query = new URLSearchParams();
    Object.entries(params).forEach(([key, val]) => {
      if (val !== undefined && val !== null && val !== '') {
        query.append(key, String(val));
      }
    });
    const qs = query.toString() ? `?${query.toString()}` : '';
    return request<AlertListResponse>(`/alerts${qs}`);
  },

  async getAlertDetail(alertId: string): Promise<AlertDetailResponse> {
    return request<AlertDetailResponse>(`/alerts/${encodeURIComponent(alertId)}`);
  },

  async updateAlertStatus(alertId: string, payload: AlertStatusUpdateRequest): Promise<AlertDetailResponse> {
    return request<AlertDetailResponse>(`/alerts/${encodeURIComponent(alertId)}/status`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  },

  async assignAlert(alertId: string, payload: AlertAssignRequest): Promise<AlertDetailResponse> {
    return request<AlertDetailResponse>(`/alerts/${encodeURIComponent(alertId)}/assign`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  },

  async getAlertHistory(alertId: string): Promise<AlertHistoryItem[]> {
    return request<AlertHistoryItem[]>(`/alerts/${encodeURIComponent(alertId)}/history`);
  },

  // Cases
  async listCases(status?: string): Promise<CaseItem[]> {
    const qs = status ? `?status=${encodeURIComponent(status)}` : '';
    return request<CaseItem[]>(`/cases${qs}`);
  },

  async createCase(payload: CaseCreateRequest): Promise<CaseItem> {
    return request<CaseItem>('/cases', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async getCaseDetail(caseId: string): Promise<CaseDetailResponse> {
    return request<CaseDetailResponse>(`/cases/${encodeURIComponent(caseId)}`);
  },

  async updateCaseStatus(caseId: string, status: string): Promise<CaseItem> {
    return request<CaseItem>(`/cases/${encodeURIComponent(caseId)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    });
  },

  async updateCaseSummary(caseId: string, summary: string): Promise<CaseItem> {
    return request<CaseItem>(`/cases/${encodeURIComponent(caseId)}/summary`, {
      method: 'PATCH',
      body: JSON.stringify({ summary }),
    });
  },

  async attachAlertsToCase(caseId: string, payload: CaseAttachAlertsRequest): Promise<CaseDetailResponse> {
    return request<CaseDetailResponse>(`/cases/${encodeURIComponent(caseId)}/alerts`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async getCaseTimeline(caseId: string): Promise<CaseTimelineResponse> {
    return request<CaseTimelineResponse>(`/cases/${encodeURIComponent(caseId)}/timeline`);
  },

  async getCaseNotes(caseId: string): Promise<CaseNoteItem[]> {
    return request<CaseNoteItem[]>(`/cases/${encodeURIComponent(caseId)}/notes`);
  },

  async addCaseNote(caseId: string, payload: CaseNoteCreateRequest): Promise<CaseNoteItem> {
    return request<CaseNoteItem>(`/cases/${encodeURIComponent(caseId)}/notes`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async getCaseReport(caseId: string, format: 'markdown' | 'json' = 'markdown'): Promise<CaseReportResponse> {
    return request<CaseReportResponse>(`/cases/${encodeURIComponent(caseId)}/report?format=${format}`);
  },

  // Detection Rules & Quality Validation
  async listDetectionRules(): Promise<RuleCatalogueItem[]> {
    return request<RuleCatalogueItem[]>('/detections/rules');
  },

  async runValidation(ruleFilter?: string): Promise<ValidationSuiteResponse> {
    return request<ValidationSuiteResponse>('/detections/validate', {
      method: 'POST',
      body: JSON.stringify(ruleFilter ? { rule_filter: ruleFilter } : {}),
    });
  },

  async getLatestValidation(): Promise<ValidationSuiteResponse> {
    return request<ValidationSuiteResponse>('/detections/validation/latest');
  },

  // Telemetry Sources & Ingestion
  async listSources(): Promise<SourceItem[]> {
    return request<SourceItem[]>('/sources');
  },

  async registerSource(payload: SourceRegisterRequest): Promise<SourceItem> {
    return request<SourceItem>('/sources', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async listSourceRuns(sourceId: string): Promise<IngestionRunItem[]> {
    return request<IngestionRunItem[]>(`/sources/${encodeURIComponent(sourceId)}/runs`);
  },

  async ingestSourceTelemetry(
    sourceId: string,
    params: { samplePreset?: string; file?: File }
  ): Promise<IngestFileResponse> {
    const formData = new FormData();
    if (params.samplePreset) {
      formData.append('sample_preset', params.samplePreset);
    }
    if (params.file) {
      formData.append('file', params.file);
    }
    return request<IngestFileResponse>(`/sources/${encodeURIComponent(sourceId)}/ingest`, {
      method: 'POST',
      body: formData,
    });
  },

  // Safe Response Playbooks
  async listPlaybooks(): Promise<PlaybookItem[]> {
    return request<PlaybookItem[]>('/playbooks');
  },

  async getPlaybook(playbookId: string): Promise<PlaybookItem> {
    return request<PlaybookItem>(`/playbooks/${encodeURIComponent(playbookId)}`);
  },

  async simulatePlaybook(playbookId: string, payload: PlaybookSimulateRequest): Promise<PlaybookSimulateResponse> {
    return request<PlaybookSimulateResponse>(`/playbooks/${encodeURIComponent(playbookId)}/simulate`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async listPlaybookRuns(): Promise<PlaybookRunHistoryItem[]> {
    return request<PlaybookRunHistoryItem[]>('/playbooks/runs');
  },
};
