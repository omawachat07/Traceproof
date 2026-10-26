import React, { useEffect, useState } from 'react';
import { motion } from 'motion/react';
import {
  ArrowLeft,
  User,
  FolderPlus,
  Play,
  AlertTriangle,
  Tag,
  Shield,
  Layers,
  Clock,
  ExternalLink,
  ChevronDown,
  ChevronRight,
  FileCode,
} from 'lucide-react';
import { api } from '../api/client';
import type { AlertDetailResponse } from '../api/types';
import { PriorityBadge } from '../components/common/PriorityBadge';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { StatusBadge } from '../components/common/StatusBadge';

interface AlertDetailPageProps {
  alertId: string;
  onBack: () => void;
  onNavigateToCase: (caseId: string) => void;
  onNavigateToPlaybook: (playbookId: string) => void;
  onShowToast: (message: string, type?: 'success' | 'error' | 'info') => void;
  onRefreshParent: () => void;
}

export const AlertDetailPage: React.FC<AlertDetailPageProps> = ({
  alertId,
  onBack,
  onNavigateToCase,
  onNavigateToPlaybook,
  onShowToast,
  onRefreshParent,
}) => {
  const [alert, setAlert] = useState<AlertDetailResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [expandedRawEventId, setExpandedRawEventId] = useState<string | null>(null);

  // Escalate / Create Case Modal state
  const [showCaseModal, setShowCaseModal] = useState<boolean>(false);
  const [caseTitle, setCaseTitle] = useState<string>('');
  const [caseSummary, setCaseSummary] = useState<string>('');

  // Triage state
  const [statusModalOpen, setStatusModalOpen] = useState<boolean>(false);
  const [newStatus, setNewStatus] = useState<string>('investigating');
  const [dispositionReason, setDispositionReason] = useState<string>('');

  const fetchAlert = async () => {
    setLoading(true);
    try {
      const data = await api.getAlertDetail(alertId);
      setAlert(data);
      setCaseTitle(`Investigate ${data.rule_id}: ${data.title}`);
      setCaseSummary(data.explanation);
    } catch (err: any) {
      onShowToast(err.message || 'Failed to fetch alert details', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlert();
  }, [alertId]);

  const handleCreateCase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!alert) return;
    try {
      const res = await api.createCase({
        title: caseTitle,
        summary: caseSummary,
        alert_ids: [alert.alert_id],
        analyst: alert.assigned_to || 'secops_lead',
        severity: alert.severity,
      });
      onShowToast(`Case created: ${res.case_id}`, 'success');
      setShowCaseModal(false);
      onNavigateToCase(res.case_id);
      onRefreshParent();
    } catch (err: any) {
      onShowToast(err.message || 'Failed to create case', 'error');
    }
  };

  const handleUpdateStatus = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!alert) return;
    try {
      await api.updateAlertStatus(alert.alert_id, {
        status: newStatus,
        analyst: alert.assigned_to || 'analyst',
        reason: dispositionReason || 'Updated from forensic alert view',
      });
      onShowToast(`Alert status updated to ${newStatus}`, 'success');
      setStatusModalOpen(false);
      fetchAlert();
      onRefreshParent();
    } catch (err: any) {
      onShowToast(err.message || 'Failed to update status', 'error');
    }
  };

  if (loading) {
    return (
      <div className="flex h-64 items-center justify-center font-mono text-xs text-[#94A3B8]">
        <span className="h-2 w-2 rounded-full bg-[#43D4F4] animate-ping mr-2" />
        Loading alert details...
      </div>
    );
  }

  if (!alert) {
    return (
      <div className="p-8 text-center space-y-4 font-mono text-xs">
        <p className="text-[#EF4444]">Alert '{alertId}' not found in repository.</p>
        <button
          onClick={onBack}
          className="px-3 py-1.5 rounded border border-[#243140] bg-[#101722] text-[#F8FAFC] hover:border-[#43D4F4] cursor-pointer"
        >
          Return to Queue
        </button>
      </div>
    );
  }

  const matchingPlaybookId = alert.rule_id.startsWith('AUTH') ? 'PB-AUTH-001' : 'PB-PROC-001';

  return (
    <motion.div
      initial={{ opacity: 0, x: 6 }}
      animate={{ opacity: 1, x: 0 }}
      transition={{ duration: 0.15 }}
      className="space-y-6"
    >
      {/* 1. TOP HEADER & BREADCRUMBS */}
      <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-[#243140]">
        <div className="flex items-center gap-3">
          <button
            onClick={onBack}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono rounded border border-[#243140] bg-[#101722] text-[#F8FAFC] hover:border-[#43D4F4] transition-colors cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5 text-[#43D4F4]" />
            <span>Back to Queue</span>
          </button>
          <div className="flex items-center gap-2">
            <PriorityBadge priority={alert.priority} reason={alert.priority_reason} />
            <SeverityBadge severity={alert.severity} />
            <StatusBadge status={alert.status} />
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => setStatusModalOpen(true)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-mono font-medium border border-[#243140] bg-[#101722] hover:bg-[#151E2B] text-[#F8FAFC] transition-colors cursor-pointer"
          >
            <Tag className="w-3.5 h-3.5 text-[#F59E0B]" />
            <span>Update Status</span>
          </button>
          <button
            onClick={() => setShowCaseModal(true)}
            className="flex items-center gap-1.5 px-3.5 py-1.5 rounded text-xs font-mono font-bold bg-[#43D4F4] hover:bg-[#43E7E0] text-[#080B10] transition-colors cursor-pointer shadow-sm"
          >
            <FolderPlus className="w-3.5 h-3.5" />
            <span>Escalate to Case</span>
          </button>
        </div>
      </div>

      {/* 2. FORENSIC IDENTIFIER & ENTITY BANNER */}
      <div className="p-5 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-4 shadow-lg">
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <span className="text-xs font-mono font-bold text-[#43D4F4] bg-[#43D4F4]/10 px-2 py-0.5 rounded border border-[#43D4F4]/20">
                {alert.rule_id}
              </span>
              <span className="text-xs font-mono text-[#94A3B8]">{alert.rule_name}</span>
            </div>
            <h2 className="text-lg font-bold text-[#F8FAFC] tracking-tight">{alert.title}</h2>
          </div>
        </div>

        <div className="p-2.5 rounded bg-[#080B10] border border-[#243140] text-xs font-mono text-[#64748B] flex items-center gap-2">
          <span className="text-[#94A3B8]">SHA-256 Fingerprint:</span>
          <span className="text-[#E2E8F0] select-all truncate">{alert.fingerprint}</span>
        </div>

        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 pt-3 border-t border-[#243140]/80 font-mono text-xs">
          <div>
            <span className="text-[10px] text-[#64748B] uppercase block">Target User / Identity</span>
            <div className="flex items-center gap-1.5 text-[#F8FAFC] font-bold mt-1">
              <User className="w-3.5 h-3.5 text-[#43D4F4]" />
              <span>{alert.username}</span>
            </div>
          </div>
          <div>
            <span className="text-[10px] text-[#64748B] uppercase block">Source IP Address</span>
            <div className="text-[#F8FAFC] font-bold mt-1">
              {alert.source_ip ? (
                <span>{alert.source_ip}</span>
              ) : (
                <span className="text-[#94A3B8] font-normal italic">— (Host Local)</span>
              )}
            </div>
          </div>
          <div>
            <span className="text-[10px] text-[#64748B] uppercase block">Assigned Analyst</span>
            <div className="text-[#E2E8F0] mt-1">{alert.assigned_to || 'unassigned'}</div>
          </div>
          <div>
            <span className="text-[10px] text-[#64748B] uppercase block">Triggered Timestamp</span>
            <div className="text-[#E2E8F0] mt-1">
              {new Date(alert.triggered_at).toISOString().replace('.000Z', 'Z')}
            </div>
          </div>
        </div>
      </div>

      {/* 3. FORENSIC EVIDENCE & CORRELATED EVENTS */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2 space-y-6">
          {/* Explanation & Rationale Box */}
          <div className="p-5 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-3">
            <h3 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase flex items-center gap-2">
              <Shield className="w-4 h-4 text-[#43D4F4]" />
              Detection Explanation
            </h3>
            <div className="p-4 rounded-lg bg-[#080B10]/80 border border-[#243140] text-xs leading-relaxed text-[#F8FAFC] font-mono">
              {alert.explanation}
            </div>

            <div className="p-3 rounded-lg bg-[#F59E0B]/10 border border-[#F59E0B]/30 text-xs text-[#F59E0B] flex items-start gap-2.5">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <div className="text-[11px] leading-relaxed">
                <strong>Forensic Assessment Notice:</strong> This detection fired based on deterministic threshold matching. Corroborating evidence across additional log sources is required to verify attacker intent.
              </div>
            </div>
          </div>

          {/* Configured Thresholds Comparison Table */}
          <div className="p-5 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-3">
            <h3 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase flex items-center gap-2">
              <Layers className="w-4 h-4 text-[#71F0AB]" />
              Observed vs. Configured Thresholds
            </h3>

            <div className="overflow-x-auto rounded-lg border border-[#243140]">
              <table className="w-full text-left text-xs font-mono border-collapse">
                <thead>
                  <tr className="border-b border-[#243140] bg-[#080B10] text-[10px] text-[#64748B] uppercase tracking-wider">
                    <th className="p-3">PARAMETER</th>
                    <th className="p-3">CONFIGURED THRESHOLD</th>
                    <th className="p-3">OBSERVED TELEMETRY</th>
                    <th className="p-3 text-right">EVALUATION</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#243140]/60">
                  <tr className="hover:bg-[#151E2B] transition-colors">
                    <td className="p-3 text-[#E2E8F0] font-semibold">Failure Threshold</td>
                    <td className="p-3 text-[#94A3B8]">
                      {alert.configured_thresholds?.min_failures ? `>= ${alert.configured_thresholds.min_failures} failures` : 'Configured'}
                    </td>
                    <td className="p-3 text-[#43D4F4] font-bold">
                      {alert.observed_failures_count} failures observed
                    </td>
                    <td className="p-3 text-right text-[#71F0AB] font-bold">EXCEEDED (TRIGGER)</td>
                  </tr>
                  <tr className="hover:bg-[#151E2B] transition-colors">
                    <td className="p-3 text-[#E2E8F0] font-semibold">Evaluation Window</td>
                    <td className="p-3 text-[#94A3B8]">
                      {alert.configured_thresholds?.failure_window_seconds
                        ? `<= ${alert.configured_thresholds.failure_window_seconds}s`
                        : alert.configured_thresholds?.window_seconds
                        ? `<= ${alert.configured_thresholds.window_seconds}s`
                        : 'Inclusive window'}
                    </td>
                    <td className="p-3 text-[#43D4F4] font-bold">
                      {alert.observed_time_window?.duration_seconds !== undefined
                        ? `${alert.observed_time_window.duration_seconds}s span`
                        : 'Within window'}
                    </td>
                    <td className="p-3 text-right text-[#71F0AB] font-bold">MATCHED</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          {/* Supporting Evidence Events with Raw JSON Inspector */}
          <div className="p-5 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-3">
            <div className="flex items-center justify-between border-b border-[#243140] pb-2.5">
              <div>
                <h3 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase">
                  Supporting Evidence Events ({alert.supporting_events.length})
                </h3>
                <p className="text-[11px] text-[#64748B]">Chronological sequence correlated into this alert</p>
              </div>
            </div>

            <div className="space-y-2">
              {alert.supporting_events.map((ev, index) => {
                const isExpanded = expandedRawEventId === ev.event_id;
                return (
                  <div
                    key={ev.event_id}
                    className="rounded-lg border border-[#243140] bg-[#080B10] overflow-hidden"
                  >
                    <div
                      onClick={() => setExpandedRawEventId(isExpanded ? null : ev.event_id)}
                      className="p-3 flex items-center justify-between gap-3 text-xs font-mono hover:bg-[#151E2B] transition-colors cursor-pointer select-none"
                    >
                      <div className="flex items-center gap-2">
                        <span className="text-[#64748B] text-[10px]">#{index + 1}</span>
                        {isExpanded ? (
                          <ChevronDown className="w-3.5 h-3.5 text-[#43D4F4]" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5 text-[#64748B]" />
                        )}
                        <span className="font-bold text-[#E2E8F0]">{ev.event_id}</span>
                        <span className="text-[10px] px-1.5 py-0.2 rounded bg-[#101722] border border-[#243140] text-[#71F0AB]">
                          {ev.event_type}
                        </span>
                      </div>

                      <div className="flex items-center gap-3 text-[#94A3B8]">
                        <span className="hidden sm:inline text-[11px]">{ev.user}</span>
                        <span
                          className={`text-[10px] uppercase font-bold px-1.5 py-0.2 rounded ${
                            ev.status === 'success'
                              ? 'bg-[#71F0AB]/10 text-[#71F0AB]'
                              : 'bg-[#EF4444]/10 text-[#EF4444]'
                          }`}
                        >
                          {ev.status}
                        </span>
                        <span className="text-[11px] text-[#64748B]">
                          {new Date(ev.timestamp).toLocaleTimeString([], {
                            hour: '2-digit',
                            minute: '2-digit',
                            second: '2-digit',
                          })}
                        </span>
                      </div>
                    </div>

                    {/* Evidence-First Inspector */}
                    {isExpanded && (
                      <div className="p-3.5 border-t border-[#243140] bg-[#04060A] space-y-3">
                        <div className="text-[10px] font-mono text-[#64748B] uppercase tracking-wider flex items-center justify-between">
                          <span>Observed Forensic Evidence</span>
                          <span>Event ID: {ev.event_id}</span>
                        </div>

                        {/* Structured Evidence Key-Value Grid */}
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs font-mono bg-[#080B10] p-3 rounded-lg border border-[#243140]">
                          <div>
                            <span className="text-[10px] text-[#64748B] block">Observed Process</span>
                            <span className="text-[#F8FAFC] font-semibold break-all">
                              {(ev.details as any)?.process_name || '—'}
                            </span>
                          </div>
                          <div>
                            <span className="text-[10px] text-[#64748B] block">Process ID / PID</span>
                            <span className="text-[#E2E8F0]">
                              {(ev.details as any)?.process_id || '—'}
                            </span>
                          </div>

                          {(ev.details as any)?.command_line && (
                            <div className="sm:col-span-2">
                              <span className="text-[10px] text-[#64748B] block">Observed Command Line</span>
                              <pre className="text-[11px] text-[#71F0AB] bg-[#101722] p-2 rounded border border-[#243140] overflow-x-auto whitespace-pre-wrap break-all mt-0.5">
                                {(ev.details as any)?.command_line}
                              </pre>
                            </div>
                          )}

                          <div>
                            <span className="text-[10px] text-[#64748B] block">Parent Process</span>
                            <span className="text-[#E2E8F0] break-all">
                              {(ev.details as any)?.parent_process_name || '—'}
                              {(ev.details as any)?.parent_process_id ? ` (PID: ${(ev.details as any).parent_process_id})` : ''}
                            </span>
                          </div>
                          <div>
                            <span className="text-[10px] text-[#64748B] block">Target Account</span>
                            <span className="text-[#43D4F4] font-semibold">
                              {ev.user || '—'}
                              {(ev.details as any)?.target_domain ? ` (${(ev.details as any).target_domain})` : ''}
                            </span>
                          </div>

                          <div>
                            <span className="text-[10px] text-[#64748B] block">Source IP / Port</span>
                            <span className="text-[#E2E8F0]">
                              {ev.source_ip ? (
                                `${ev.source_ip}${(ev.details as any)?.source_port ? `:${(ev.details as any).source_port}` : ''}`
                              ) : (
                                <span className="text-[#64748B] italic">— (Host Local)</span>
                              )}
                            </span>
                          </div>
                          <div>
                            <span className="text-[10px] text-[#64748B] block">Log Channel & Record ID</span>
                            <span className="text-[#E2E8F0]">
                              {(ev.details as any)?.channel || '—'}
                              {(ev.details as any)?.record_id ? ` (Rec #${(ev.details as any).record_id})` : ''}
                            </span>
                          </div>

                          {(ev.details as any)?.logon_type && (
                            <div>
                              <span className="text-[10px] text-[#64748B] block">Logon Type</span>
                              <span className="text-[#E2E8F0]">Type {(ev.details as any).logon_type}</span>
                            </div>
                          )}

                          {(ev.details as any)?.failure_reason && (
                            <div className="sm:col-span-2">
                              <span className="text-[10px] text-[#64748B] block">Failure Reason / Status</span>
                              <span className="text-[#EF4444]">
                                {(ev.details as any).failure_reason} (Status: {(ev.details as any)?.failure_status || '—'})
                              </span>
                            </div>
                          )}
                        </div>

                        {/* Normalized JSON Inspector */}
                        <div className="space-y-1">
                          <div className="flex items-center justify-between text-[10px] font-mono text-[#64748B]">
                            <span className="flex items-center gap-1 text-[#43D4F4]">
                              <FileCode className="w-3 h-3" />
                              Normalized Event JSON
                            </span>
                          </div>
                          <pre className="text-[11px] font-mono text-[#A7F3D0] bg-[#080B10] p-3 rounded border border-[#243140] overflow-x-auto leading-relaxed max-h-56">
                            {JSON.stringify(ev, null, 2)}
                          </pre>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* Right Rail: SOP Playbook Trigger, Linked Cases & Audit History */}
        <div className="space-y-6">
          {/* Safe Playbook Advisory Box */}
          <div className="p-5 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-3">
            <div className="flex items-center justify-between border-b border-[#243140] pb-2">
              <h3 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase">
                Recommended Playbook
              </h3>
            </div>
            <p className="text-xs text-[#94A3B8] leading-relaxed">
              Standardized incident procedure mapped to <strong>{alert.rule_id}</strong> triggers.
            </p>
            <div className="p-3 rounded bg-[#080B10]/80 border border-[#243140] text-xs font-mono text-[#E2E8F0]">
              <span className="text-[#43D4F4] font-bold block">{matchingPlaybookId}</span>
              <span className="text-[11px] text-[#64748B]">Human-approved simulated mitigation</span>
            </div>
            <button
              onClick={() => onNavigateToPlaybook(matchingPlaybookId)}
              className="flex items-center justify-center gap-2 w-full py-2 text-xs font-mono font-medium text-[#F8FAFC] bg-[#151E2B]/80 hover:bg-[#1C283A] border border-[#243140] rounded transition-colors cursor-pointer"
            >
              <Play className="w-3.5 h-3.5 text-[#71F0AB]" />
              <span>Simulate Playbook</span>
            </button>
          </div>

          {/* Linked Incident Cases */}
          <div className="p-5 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-3">
            <h3 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase border-b border-[#243140] pb-2">
              Linked Cases
            </h3>
            {alert.linked_cases.length === 0 ? (
              <p className="text-xs text-[#64748B] font-mono">
                No cases attached yet. Click 'Escalate to Case' to create an investigation case.
              </p>
            ) : (
              <div className="space-y-2">
                {alert.linked_cases.map((c) => (
                  <div
                    key={c.case_id}
                    onClick={() => onNavigateToCase(c.case_id)}
                    className="p-3 rounded bg-[#080B10]/80 border border-[#243140] hover:border-[#43D4F4] transition-colors cursor-pointer space-y-1 font-mono text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-[#43D4F4]">{c.case_id}</span>
                      <StatusBadge status={c.status} />
                    </div>
                    <p className="text-[#E2E8F0] font-sans truncate">{c.title}</p>
                    <div className="flex items-center justify-between text-[10px] text-[#64748B] pt-1">
                      <span>Severity: {c.severity}</span>
                      <span className="flex items-center gap-1 text-[#43D4F4]">
                        Open Case <ExternalLink className="w-3 h-3" />
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Append-Only Audit History Trail */}
          <div className="p-5 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-3">
            <div className="flex items-center justify-between border-b border-[#243140] pb-2">
              <h3 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase">
                Audit History
              </h3>
              <Clock className="w-3.5 h-3.5 text-[#64748B]" />
            </div>

            {alert.history.length === 0 ? (
              <p className="text-xs text-[#64748B] font-mono">No lifecycle transitions recorded.</p>
            ) : (
              <div className="relative border-l border-[#243140] ml-2 pl-4 space-y-3 font-mono text-xs">
                {alert.history.map((h) => (
                  <div key={h.history_id} className="relative space-y-0.5">
                    <span className="absolute -left-[21px] top-1.5 h-2 w-2 rounded-full bg-[#43D4F4]" />
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="text-[#E2E8F0] font-bold">{h.action.toUpperCase()}</span>
                      <span className="text-[10px] text-[#64748B]">
                        {new Date(h.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                      </span>
                    </div>
                    {h.field_changed && (
                      <p className="text-[11px] text-[#94A3B8]">
                        {h.field_changed}: <span className="line-through text-[#64748B]">{h.old_value || 'none'}</span>{' '}
                        &rarr; <span className="text-[#71F0AB]">{h.new_value}</span>
                      </p>
                    )}
                    {h.reason && <p className="text-[10px] text-[#64748B] italic">"{h.reason}"</p>}
                    <p className="text-[10px] text-[#64748B]">Actor: {h.actor}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* MODAL 1: ESCALATE TO CASE */}
      {showCaseModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="w-full max-w-lg p-6 rounded-xl border border-[#243140] bg-[#101722] shadow-2xl space-y-4 font-mono text-xs">
            <h3 className="text-sm font-semibold text-[#F8FAFC] uppercase tracking-wide">
              Create Incident Case
            </h3>
            <p className="text-[#94A3B8] text-[11px]">
              Target Alert: <span className="text-[#43D4F4] font-bold">{alert.alert_id}</span> ({alert.rule_id})
            </p>
            <form onSubmit={handleCreateCase} className="space-y-3">
              <div>
                <label className="block text-[11px] text-[#94A3B8] mb-1 uppercase">Case Title</label>
                <input
                  type="text"
                  required
                  value={caseTitle}
                  onChange={(e) => setCaseTitle(e.target.value)}
                  className="w-full px-3 py-2 rounded border border-[#243140] bg-[#080B10] text-[#F8FAFC] focus:outline-none focus:border-[#43D4F4]"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[#94A3B8] mb-1 uppercase">Executive Summary</label>
                <textarea
                  required
                  rows={3}
                  value={caseSummary}
                  onChange={(e) => setCaseSummary(e.target.value)}
                  className="w-full px-3 py-2 rounded border border-[#243140] bg-[#080B10] text-[#F8FAFC] focus:outline-none focus:border-[#43D4F4] resize-none"
                />
              </div>
              <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#243140]">
                <button
                  type="button"
                  onClick={() => setShowCaseModal(false)}
                  className="px-4 py-2 rounded border border-[#243140] bg-[#080B10] text-[#94A3B8] hover:text-[#F8FAFC] cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded bg-[#43D4F4] hover:bg-[#43E7E0] text-[#080B10] font-bold cursor-pointer transition-colors"
                >
                  Create Incident Case
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL 2: UPDATE STATUS */}
      {statusModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="w-full max-w-md p-6 rounded-xl border border-[#243140] bg-[#101722] shadow-2xl space-y-4 font-mono text-xs">
            <h3 className="text-sm font-semibold text-[#F8FAFC] uppercase tracking-wide">
              Update Alert Status
            </h3>
            <form onSubmit={handleUpdateStatus} className="space-y-3">
              <div>
                <label className="block text-[11px] text-[#94A3B8] mb-1 uppercase">Target Status</label>
                <select
                  value={newStatus}
                  onChange={(e) => setNewStatus(e.target.value)}
                  className="w-full px-3 py-2 rounded border border-[#243140] bg-[#080B10] text-[#F8FAFC] focus:outline-none focus:border-[#43D4F4]"
                >
                  <option value="triaged">triaged</option>
                  <option value="investigating">investigating</option>
                  <option value="escalated">escalated</option>
                  <option value="resolved">resolved</option>
                  <option value="false_positive">false_positive</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-[#94A3B8] mb-1 uppercase">Disposition Notes</label>
                <textarea
                  required
                  rows={2}
                  value={dispositionReason}
                  onChange={(e) => setDispositionReason(e.target.value)}
                  className="w-full px-3 py-2 rounded border border-[#243140] bg-[#080B10] text-[#F8FAFC] focus:outline-none focus:border-[#43D4F4] resize-none"
                  placeholder="Reason for lifecycle transition..."
                />
              </div>
              <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#243140]">
                <button
                  type="button"
                  onClick={() => setStatusModalOpen(false)}
                  className="px-4 py-2 rounded border border-[#243140] bg-[#080B10] text-[#94A3B8] hover:text-[#F8FAFC] cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded bg-[#F59E0B] hover:bg-[#F59E0B]/90 text-[#080B10] font-bold cursor-pointer transition-colors"
                >
                  Update Lifecycle
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </motion.div>
  );
};
