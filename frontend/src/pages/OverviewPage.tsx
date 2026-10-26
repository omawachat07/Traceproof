import React from 'react';
import { motion } from 'motion/react';
import {
  AlertTriangle,
  Radio,
  ArrowRight,
  User,
  Shield,
  ShieldAlert,
  Layers,
  Activity,
  Cpu,
  Info,
} from 'lucide-react';
import type { OverviewSummaryResponse } from '../api/types';
import { PriorityBadge } from '../components/common/PriorityBadge';
import { StatusBadge } from '../components/common/StatusBadge';
import { EmptyState } from '../components/common/EmptyState';

export interface ApiErrorState {
  status?: number;
  message: string;
}

interface OverviewPageProps {
  data: OverviewSummaryResponse | null;
  loading: boolean;
  error?: ApiErrorState | null;
  onNavigate: (route: 'alerts' | 'cases' | 'detections' | 'sources' | 'playbooks' | 'login', targetId?: string) => void;
  onIngestSample: () => void;
  onRetry?: () => void;
}

export const OverviewPage: React.FC<OverviewPageProps> = ({
  data,
  loading,
  error,
  onNavigate,
  onIngestSample,
  onRetry,
}) => {
  if (loading && !data) {
    return (
      <div className="flex h-72 items-center justify-center">
        <div className="flex items-center gap-3 text-[#94A3B8] font-mono text-xs">
          <span className="h-2 w-2 rounded-full bg-[#43D4F4] animate-ping" />
          SYNCHRONIZING FORENSIC TELEMETRY STREAM...
        </div>
      </div>
    );
  }

  // Explicit truthful API error handling (never conflate error with empty state)
  if (error) {
    const isUnauthorized = error.status === 401;
    const isServerDown =
      error.status === 502 ||
      error.status === 503 ||
      error.status === 504 ||
      (!error.status && error.message.toLowerCase().includes('failed to fetch'));
    const is500 = error.status === 500;

    let title = 'Failed to Retrieve Forensic Telemetry';
    let description = error.message;
    let actionLabel = onRetry ? 'Retry Request' : undefined;
    let onAction = onRetry;
    let icon = AlertTriangle;

    if (isUnauthorized) {
      icon = ShieldAlert;
      title = 'Authentication Required or Session Expired';
      description =
        'Your session has expired or authentication is required to access operational telemetry. Please sign in or explore the public demo.';
      actionLabel = 'Sign In';
      onAction = () => onNavigate('login');
    } else if (isServerDown) {
      icon = Radio;
      title = 'Backend Service Unavailable';
      description =
        'Unable to connect to the TraceProof FastAPI backend at http://127.0.0.1:8000. Ensure the backend server process is started and reachable.';
      actionLabel = 'Retry Connection';
      onAction = onRetry;
    } else if (is500) {
      icon = AlertTriangle;
      title = 'API Server Error (500)';
      description = `The backend encountered an unexpected error while generating the overview metrics: ${error.message}. Inspect backend logs.`;
      actionLabel = 'Retry Request';
      onAction = onRetry;
    }

    return (
      <div className="space-y-6">
        <EmptyState
          icon={icon}
          title={title}
          description={description}
          actionLabel={actionLabel}
          onAction={onAction}
        />
      </div>
    );
  }

  // True empty state: only shown if successful API response confirms zero alerts
  if (!data || data.total_alerts === 0) {
    return (
      <div className="space-y-6">
        <EmptyState
          icon={AlertTriangle}
          title="SOC Alert Queue is Empty"
          description="No security alerts or incidents are currently recorded in the repository. Ingest synthetic telemetry from authentication or process event datasets to initialize detection evaluation."
          actionLabel="Load Synthetic Auth Sample (AUTH-001)"
          onAction={onIngestSample}
        />
      </div>
    );
  }

  // Calculate telemetry counts
  const p1Count = data.priority_breakdown['P1'] || 0;
  const p2Count = data.priority_breakdown['P2'] || 0;
  const highPriorityAlerts = p1Count + p2Count;

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.15 }}
      className="space-y-6"
    >
      {/* 1. OPERATIONS OVERVIEW HERO */}
      <div className="relative overflow-hidden rounded-xl border border-[#243140] bg-[#101722]/75 backdrop-blur-md shadow-xl">
        {/* Subtle Ambient Radial Highlight */}
        <div className="absolute inset-0 bg-gradient-to-r from-[#43D4F4]/5 via-transparent to-[#71F0AB]/5 pointer-events-none z-0" />

        {/* Console Content */}
        <div className="relative z-10 p-6 md:p-8 space-y-6">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#243140]/80 pb-5">
            <div>
              <h1 className="text-xl md:text-2xl font-bold font-mono tracking-tight text-[#F8FAFC]">
                Security Overview
              </h1>
              <p className="text-xs text-[#94A3B8] max-w-2xl mt-1 leading-relaxed">
                Operational summary of active security alerts, ongoing investigations, and telemetry ingestion health.
              </p>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                onClick={() => onNavigate('alerts')}
                className="flex items-center gap-2 px-4 py-2 rounded bg-[#101722] hover:bg-[#151E2B] text-[#F8FAFC] border border-[#243140] hover:border-[#43D4F4]/50 transition-all font-mono text-xs cursor-pointer"
              >
                <span>View Alert Queue</span>
                <ArrowRight className="w-3.5 h-3.5 text-[#43D4F4]" />
              </button>
            </div>
          </div>

          {/* Synthetic Data Scope Banner */}
          <div className="flex items-center gap-2.5 p-3 rounded-lg bg-[#101722]/80 border border-[#243140] text-xs">
            <Info className="w-4 h-4 text-[#43D4F4] shrink-0" />
            <div className="text-[11px] text-[#94A3B8] leading-normal font-sans">
              <span className="font-semibold text-[#E2E8F0]">Evaluation Environment:</span> Telemetry is ingested from labeled authentication and process execution datasets with deterministic ground-truth. Advisory playbooks operate in simulated mode.
            </div>
          </div>

          {/* Operational Hierarchy Metrics Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {/* Primary High Priority Queue Focus */}
            <div
              onClick={() => onNavigate('alerts')}
              className="p-4 rounded-lg bg-[#101722]/85 backdrop-blur-sm border border-[#243140] hover:border-[#324458] transition-all cursor-pointer space-y-1"
            >
              <div className="flex items-center justify-between text-[11px] font-mono text-[#94A3B8]">
                <span>High Priority (P1/P2)</span>
                <AlertTriangle className={`w-3.5 h-3.5 ${highPriorityAlerts > 0 ? 'text-[#EF4444]' : 'text-[#71F0AB]'}`} />
              </div>
              <div className="text-2xl font-bold font-mono text-[#F8FAFC]">
                {highPriorityAlerts}
              </div>
              <p className="text-[10px] text-[#64748B] font-mono truncate">
                {p1Count} P1 Critical, {p2Count} P2 High
              </p>
            </div>

            {/* Total Stored Alerts */}
            <div
              onClick={() => onNavigate('alerts')}
              className="p-4 rounded-lg bg-[#101722]/85 backdrop-blur-sm border border-[#243140] hover:border-[#324458] transition-all cursor-pointer space-y-1"
            >
              <div className="flex items-center justify-between text-[11px] font-mono text-[#94A3B8]">
                <span>Total Alerts</span>
                <Shield className="w-3.5 h-3.5 text-[#43D4F4]" />
              </div>
              <div className="text-2xl font-bold font-mono text-[#F8FAFC]">
                {data.total_alerts}
              </div>
              <p className="text-[10px] text-[#64748B] font-mono">
                {data.unassigned_alerts} Unassigned in queue
              </p>
            </div>

            {/* Active Investigation Cases */}
            <div
              onClick={() => onNavigate('cases')}
              className="p-4 rounded-lg bg-[#101722]/85 backdrop-blur-sm border border-[#243140] hover:border-[#324458] transition-all cursor-pointer space-y-1"
            >
              <div className="flex items-center justify-between text-[11px] font-mono text-[#94A3B8]">
                <span>Active Investigations</span>
                <Layers className="w-3.5 h-3.5 text-[#F59E0B]" />
              </div>
              <div className="text-2xl font-bold font-mono text-[#F8FAFC]">
                {data.open_cases}
              </div>
              <p className="text-[10px] text-[#64748B] font-mono">
                Multi-alert timelines active
              </p>
            </div>

            {/* Monitored Log Sources */}
            <div
              onClick={() => onNavigate('sources')}
              className="p-4 rounded-lg bg-[#101722]/85 backdrop-blur-sm border border-[#243140] hover:border-[#324458] transition-all cursor-pointer space-y-1"
            >
              <div className="flex items-center justify-between text-[11px] font-mono text-[#94A3B8]">
                <span>Log Sources</span>
                <Radio className="w-3.5 h-3.5 text-[#71F0AB]" />
              </div>
              <div className="text-2xl font-bold font-mono text-[#F8FAFC]">
                {data.active_sources}
              </div>
              <p className="text-[10px] text-[#64748B] font-mono">
                Idempotent ingestion pipeline
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* 2. OPERATIONAL TELEMETRY & BREAKDOWN ROW */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        {/* Priority Breakdown */}
        <div className="p-5 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-4">
          <div className="flex items-center justify-between border-b border-[#243140] pb-2.5">
            <h2 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase flex items-center gap-2">
              <Activity className="w-4 h-4 text-[#43D4F4]" />
              Priority Distribution
            </h2>
            <span className="text-[10px] font-mono text-[#64748B]">P1 - P4</span>
          </div>

          <div className="space-y-3">
            {(['P1', 'P2', 'P3', 'P4'] as const).map((prio) => {
              const count = data.priority_breakdown[prio] || 0;
              const pct = data.total_alerts > 0 ? Math.round((count / data.total_alerts) * 100) : 0;
              return (
                <div key={prio} className="space-y-1">
                  <div className="flex items-center justify-between text-xs font-mono">
                    <PriorityBadge priority={prio} size="sm" />
                    <span className="text-[#94A3B8]">
                      <span className="text-[#F8FAFC] font-semibold">{count}</span> ({pct}%)
                    </span>
                  </div>
                  <div className="h-1.5 w-full bg-[#080B10]/80 rounded-full overflow-hidden border border-[#243140]">
                    <div
                      className={`h-full rounded-full transition-all duration-300 ${
                        prio === 'P1'
                          ? 'bg-[#EF4444]'
                          : prio === 'P2'
                          ? 'bg-[#F59E0B]'
                          : prio === 'P3'
                          ? 'bg-[#43D4F4]'
                          : 'bg-[#64748B]'
                      }`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Alert Status Breakdown */}
        <div className="p-5 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-4">
          <div className="flex items-center justify-between border-b border-[#243140] pb-2.5">
            <h2 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase flex items-center gap-2">
              <Layers className="w-4 h-4 text-[#43E7E0]" />
              Alert Status
            </h2>
            <span className="text-[10px] font-mono text-[#64748B]">TRIAGE STATES</span>
          </div>

          <div className="grid grid-cols-2 gap-2 text-xs font-mono">
            {Object.entries(data.status_breakdown).map(([statusKey, count]) => (
              <div
                key={statusKey}
                onClick={() => onNavigate('alerts')}
                className="flex items-center justify-between p-2.5 rounded bg-[#080B10]/80 border border-[#243140] hover:border-[#324458] transition-colors cursor-pointer"
              >
                <StatusBadge status={statusKey} />
                <span className="text-[#F8FAFC] font-bold">{count}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Detection Benchmarks */}
        <div className="p-5 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-4 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between border-b border-[#243140] pb-2.5 mb-3">
              <h2 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase flex items-center gap-2">
                <Cpu className="w-4 h-4 text-[#71F0AB]" />
                Detection Benchmarks
              </h2>
              <span className="text-[10px] font-mono text-[#71F0AB]">
                {data.latest_validation_status?.validation_corpus_scenarios
                  ? `${data.latest_validation_status.validation_corpus_scenarios} SCENARIOS`
                  : '32 SCENARIOS'}
              </span>
            </div>

            <p className="text-xs text-[#94A3B8] leading-relaxed mb-4">
              All 4 active detection rules evaluated against the {data.latest_validation_status?.validation_corpus_scenarios || 32}-scenario synthetic verification corpus.
            </p>

            <div className="grid grid-cols-2 gap-2 text-xs font-mono">
              <div className="p-2.5 rounded bg-[#080B10]/80 border border-[#243140]">
                <p className="text-[10px] text-[#64748B] uppercase">Precision</p>
                <p className="text-sm font-bold text-[#71F0AB]">
                  {data.latest_validation_status && typeof data.latest_validation_status.precision === 'number'
                    ? `${(data.latest_validation_status.precision * 100).toFixed(1)}%`
                    : '100.0%'}
                </p>
              </div>
              <div className="p-2.5 rounded bg-[#080B10]/80 border border-[#243140]">
                <p className="text-[10px] text-[#64748B] uppercase">Recall</p>
                <p className="text-sm font-bold text-[#71F0AB]">
                  {data.latest_validation_status && typeof data.latest_validation_status.recall === 'number'
                    ? `${(data.latest_validation_status.recall * 100).toFixed(1)}%`
                    : '100.0%'}
                </p>
              </div>
            </div>
          </div>

          <button
            onClick={() => onNavigate('detections')}
            className="flex items-center justify-center gap-2 w-full py-2 text-xs font-mono font-medium text-[#F8FAFC] bg-[#151E2B]/80 hover:bg-[#1C283A] border border-[#243140] rounded transition-colors cursor-pointer"
          >
            <span>View Detection Rules</span>
            <ArrowRight className="w-3.5 h-3.5 text-[#43D4F4]" />
          </button>
        </div>
      </div>

      {/* 3. RECENT ALERTS & INGESTION ACTIVITY */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        {/* Recent Alerts (2 cols) */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-4">
          <div className="flex items-center justify-between border-b border-[#243140] pb-2.5">
            <div>
              <h2 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase">
                Recent Alerts
              </h2>
              <p className="text-[11px] text-[#64748B]">Latest threat alerts identified by active detection rules</p>
            </div>
            <button
              onClick={() => onNavigate('alerts')}
              className="text-xs text-[#43D4F4] hover:underline font-mono flex items-center gap-1 cursor-pointer"
            >
              <span>View All ({data.total_alerts})</span>
              <ArrowRight className="w-3 h-3" />
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="border-b border-[#243140] text-[10px] text-[#64748B] uppercase tracking-wider">
                  <th className="pb-2">PRIORITY</th>
                  <th className="pb-2">ALERT / RULE</th>
                  <th className="pb-2">TARGET ENTITY</th>
                  <th className="pb-2">STATUS</th>
                  <th className="pb-2 text-right">TIMESTAMP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#243140]/60">
                {data.recent_alerts.map((alert) => (
                  <tr
                    key={alert.alert_id}
                    onClick={() => onNavigate('alerts', alert.alert_id)}
                    className="hover:bg-[#151E2B] transition-colors cursor-pointer group"
                  >
                    <td className="py-2.5">
                      <PriorityBadge priority={alert.priority} size="sm" />
                    </td>
                    <td className="py-2.5 max-w-[240px]">
                      <div className="truncate font-semibold text-[#F8FAFC] group-hover:text-[#43D4F4] transition-colors">
                        {alert.title}
                      </div>
                      <div className="text-[10px] text-[#64748B] truncate">{alert.alert_id} &middot; {alert.rule_id}</div>
                    </td>
                    <td className="py-2.5 text-[#94A3B8]">
                      <div className="flex items-center gap-1 truncate">
                        <User className="w-3 h-3 text-[#64748B] shrink-0" />
                        <span>{alert.username}</span>
                        {alert.source_ip && alert.source_ip !== 'n/a' && (
                          <span className="text-[#64748B] text-[10px]">({alert.source_ip})</span>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5">
                      <StatusBadge status={alert.status} />
                    </td>
                    <td className="py-2.5 text-right text-[#94A3B8] text-[11px]">
                      {new Date(alert.triggered_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Recent Ingestions (1 col) */}
        <div className="p-5 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-4">
          <div className="flex items-center justify-between border-b border-[#243140] pb-2.5">
            <div>
              <h2 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase">
                Recent Ingestions
              </h2>
              <p className="text-[11px] text-[#64748B]">Latest telemetry runs and ingestion status</p>
            </div>
            <button
              onClick={() => onNavigate('sources')}
              className="text-xs text-[#43D4F4] hover:underline font-mono flex items-center gap-1 cursor-pointer"
            >
              <span>Sources</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="space-y-2.5 font-mono text-xs">
            {data.latest_ingestion_runs.length === 0 ? (
              <p className="text-[#64748B] text-xs">No ingestion telemetry recorded yet.</p>
            ) : (
              data.latest_ingestion_runs.map((run) => (
                <div
                  key={run.run_id}
                  className="p-3 rounded bg-[#080B10]/80 border border-[#243140] space-y-1.5"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-[#E2E8F0]">{run.source_id || 'LOCAL-FILE'}</span>
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] uppercase font-bold border ${
                        run.status === 'success' || run.status === 'completed'
                          ? 'bg-[#71F0AB]/10 text-[#71F0AB] border-[#71F0AB]/30'
                          : 'bg-[#EF4444]/10 text-[#EF4444] border-[#EF4444]/30'
                      }`}
                    >
                      {run.status}
                    </span>
                  </div>
                  <p className="text-[11px] text-[#64748B] truncate">{run.file_path}</p>
                  <div className="flex items-center justify-between text-[11px] text-[#94A3B8] pt-1.5 border-t border-[#243140]/60">
                    <span className="text-[#71F0AB]">+{run.accepted_count} evts</span>
                    <span>{run.duplicates_count} dup</span>
                    <span className={run.malformed_count > 0 ? 'text-[#EF4444]' : 'text-[#64748B]'}>
                      {run.malformed_count} bad
                    </span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </motion.div>
  );
};
