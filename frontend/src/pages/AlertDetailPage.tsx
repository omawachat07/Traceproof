import React, { useEffect, useState } from 'react';
import { motion } from 'motion/react';
import {
  ArrowLeft,
  User,
  FolderPlus,
  Play,
  AlertTriangle,
  Tag,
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
        reason: dispositionReason || 'Updated from alert forensic view',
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
      <div className="flex h-64 items-center justify-center font-mono text-xs text-slate-400">
        <span className="h-2 w-2 rounded-full bg-teal-400 animate-ping mr-2" />
        Loading alert forensic evidence...
      </div>
    );
  }

  if (!alert) {
    return (
      <div className="p-8 text-center space-y-4 font-mono text-xs">
        <p className="text-red-400">Alert '{alertId}' not found.</p>
        <button
          onClick={onBack}
          className="px-3 py-1.5 rounded border border-[#202d4a] bg-[#10172b] text-slate-300 hover:text-white"
        >
          Return to Queue
        </button>
      </div>
    );
  }

  const matchingPlaybookId = alert.rule_id.startsWith('AUTH') ? 'PB-AUTH-001' : 'PB-PROC-001';

  return (
    <motion.div
      initial={{ opacity: 0, x: 8 }}
      animate={{ opacity: 1, x: 0 }}
      transition={{ duration: 0.2 }}
      className="space-y-6"
    >
      {/* Top Header & Breadcrumbs */}
      <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-[#1c2944]">
        <div className="flex items-center gap-3">
          <button
            onClick={onBack}
            className="flex items-center gap-1.5 px-2.5 py-1 text-xs font-mono rounded border border-[#1e2a44] bg-[#0c1222] text-slate-300 hover:bg-[#131b31] transition-colors cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>QUEUE</span>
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
            className="flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-mono font-medium border border-[#202d4a] bg-[#10172b] hover:bg-[#152038] text-slate-200 transition-colors cursor-pointer"
          >
            <Tag className="w-3.5 h-3.5 text-amber-400" />
            <span>Update Status</span>
          </button>
          <button
            onClick={() => setShowCaseModal(true)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-mono font-medium border border-teal-500/40 bg-teal-500/20 hover:bg-teal-500/30 text-teal-300 transition-colors cursor-pointer"
          >
            <FolderPlus className="w-3.5 h-3.5" />
            <span>Escalate to Case</span>
          </button>
        </div>
      </div>

      {/* Main Title & Metadata Card */}
      <div className="p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] space-y-4">
        <div>
          <span className="text-[11px] font-mono font-bold text-teal-400 uppercase tracking-wider">
            {alert.rule_id} • {alert.rule_name}
          </span>
          <h2 className="text-lg font-bold text-slate-100 tracking-tight mt-1">{alert.title}</h2>
          <p className="text-xs font-mono text-slate-400 mt-1">
            Fingerprint: <span className="text-slate-300">{alert.fingerprint}</span>
          </p>
        </div>

        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 pt-3 border-t border-[#18233b] font-mono text-xs">
          <div>
            <span className="text-[10px] text-slate-400 uppercase">Target Identity</span>
            <div className="flex items-center gap-1.5 text-slate-200 font-bold mt-0.5">
              <User className="w-3.5 h-3.5 text-slate-400" />
              <span>{alert.username}</span>
            </div>
          </div>
          <div>
            <span className="text-[10px] text-slate-400 uppercase">Source IP</span>
            <div className="text-slate-200 font-bold mt-0.5">{alert.source_ip}</div>
          </div>
          <div>
            <span className="text-[10px] text-slate-400 uppercase">Assigned Analyst</span>
            <div className="text-slate-200 mt-0.5">{alert.assigned_to || 'unassigned'}</div>
          </div>
          <div>
            <span className="text-[10px] text-slate-400 uppercase">Triggered (UTC)</span>
            <div className="text-slate-200 mt-0.5">
              {new Date(alert.triggered_at).toISOString().replace('.000Z', 'Z')}
            </div>
          </div>
        </div>
      </div>

      {/* Detection Explanation & Rationale */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2 space-y-6">
          {/* Explanation Box */}
          <div className="p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] space-y-3">
            <h3 className="text-xs font-semibold tracking-wider text-slate-300 uppercase">
              Detection Explanation & Operational Rationale
            </h3>
            <div className="p-3.5 rounded bg-[#070d18] border border-[#18233b] text-xs leading-relaxed text-slate-200 font-mono">
              {alert.explanation}
            </div>

            <div className="p-3 rounded bg-amber-500/10 border border-amber-500/30 text-[11px] text-amber-300 flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <span>
                <strong>Analyst Notice:</strong> This alert represents a deterministic heuristic indicator meeting rule thresholds. It requires corroborating evidence and does not definitively prove malicious compromise.
              </span>
            </div>
          </div>

          {/* Supporting Evidence Events */}
          <div className="p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold tracking-wider text-slate-300 uppercase">
                Correlated Evidence Events ({alert.supporting_events.length})
              </h3>
              <span className="text-[11px] font-mono text-slate-400">Chronological Audit Sequence</span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead>
                  <tr className="border-b border-[#1c2944] text-[11px] text-slate-400 uppercase">
                    <th className="pb-2">Event ID</th>
                    <th className="pb-2">Timestamp (UTC)</th>
                    <th className="pb-2">Action</th>
                    <th className="pb-2">Status</th>
                    <th className="pb-2">User</th>
                    <th className="pb-2">IP</th>
                    <th className="pb-2 text-right">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#152035]">
                  {alert.supporting_events.map((ev) => (
                    <React.Fragment key={ev.event_id}>
                      <tr className="hover:bg-[#10172b] transition-colors">
                        <td className="py-2 text-teal-400">{ev.event_id}</td>
                        <td className="py-2 text-slate-400">
                          {new Date(ev.timestamp).toISOString().replace('.000Z', 'Z')}
                        </td>
                        <td className="py-2 text-slate-200">{ev.action}</td>
                        <td className="py-2">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] uppercase font-bold border ${
                              ev.status === 'success'
                                ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                                : 'bg-red-500/10 text-red-400 border-red-500/30'
                            }`}
                          >
                            {ev.status}
                          </span>
                        </td>
                        <td className="py-2 text-slate-300">{ev.user}</td>
                        <td className="py-2 text-slate-400">{ev.source_ip}</td>
                        <td className="py-2 text-right">
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedRawEventId(
                                expandedRawEventId === ev.event_id ? null : ev.event_id
                              )
                            }
                            className="text-slate-400 hover:text-teal-300 transition-colors cursor-pointer text-[11px]"
                          >
                            {expandedRawEventId === ev.event_id ? 'Hide JSON' : 'Inspect'}
                          </button>
                        </td>
                      </tr>
                      {expandedRawEventId === ev.event_id && (
                        <tr className="bg-[#070b16]">
                          <td colSpan={7} className="p-3">
                            <pre className="text-[10px] text-slate-300 bg-[#090f1d] p-3 rounded border border-[#1e2a44] overflow-x-auto max-h-48">
                              {JSON.stringify(ev.details || ev, null, 2)}
                            </pre>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* Sidebar: Recommended Steps, Thresholds, Audit History */}
        <div className="space-y-6">
          {/* Advisory Response Playbook Recommendation */}
          <div className="p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] space-y-3">
            <h3 className="text-xs font-semibold tracking-wider text-slate-300 uppercase">
              Recommended Playbook
            </h3>
            <p className="text-xs text-slate-400 leading-relaxed font-mono">
              Trigger human-in-the-loop advisory response playbook{' '}
              <strong className="text-teal-400">{matchingPlaybookId}</strong> for this alert category.
            </p>
            <button
              onClick={() => onNavigateToPlaybook(matchingPlaybookId)}
              className="flex items-center justify-center gap-1.5 w-full py-2 rounded text-xs font-mono font-medium border border-teal-500/40 bg-teal-500/15 hover:bg-teal-500/25 text-teal-300 transition-colors cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              <span>Simulate {matchingPlaybookId}</span>
            </button>
          </div>

          {/* Thresholds Comparison */}
          <div className="p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] space-y-3">
            <h3 className="text-xs font-semibold tracking-wider text-slate-300 uppercase">
              Configured Thresholds
            </h3>
            <div className="space-y-2 text-xs font-mono">
              <div className="flex justify-between p-2 rounded bg-[#0f172a] border border-[#18233b]">
                <span className="text-slate-400">Observed Failures:</span>
                <span className="text-slate-200 font-bold">{alert.observed_failures_count}</span>
              </div>
              <div className="flex justify-between p-2 rounded bg-[#0f172a] border border-[#18233b]">
                <span className="text-slate-400">Time Window:</span>
                <span className="text-slate-200 font-bold">
                  {alert.observed_time_window.window_seconds ||
                    alert.observed_time_window.failure_duration_seconds ||
                    '-'}
                  s
                </span>
              </div>
            </div>
          </div>

          {/* Audit History */}
          <div className="p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] space-y-3">
            <h3 className="text-xs font-semibold tracking-wider text-slate-300 uppercase">
              Audit Trail ({alert.history.length})
            </h3>
            <div className="space-y-2.5 font-mono text-[11px]">
              {alert.history.map((h, idx) => (
                <div key={idx} className="p-2.5 rounded bg-[#0f172a] border border-[#18233b] space-y-1">
                  <div className="flex items-center justify-between text-slate-400">
                    <span className="font-bold text-slate-200 uppercase">{h.action}</span>
                    <span>{new Date(h.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
                  </div>
                  <p className="text-slate-400 text-[10px]">
                    By <span className="text-teal-400">{h.actor}</span>
                    {h.field_changed ? ` • changed ${h.field_changed} to '${h.new_value}'` : ''}
                  </p>
                  {h.reason && <p className="text-slate-400 italic">"{h.reason}"</p>}
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Escalate to Case Modal */}
      {showCaseModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="w-full max-w-lg p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] shadow-2xl space-y-4 font-mono text-xs">
            <h3 className="text-sm font-semibold text-slate-100 uppercase tracking-wide">
              Create Incident Investigation Case
            </h3>
            <form onSubmit={handleCreateCase} className="space-y-3">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1 uppercase">Case Title</label>
                <input
                  type="text"
                  required
                  value={caseTitle}
                  onChange={(e) => setCaseTitle(e.target.value)}
                  className="w-full px-3 py-1.5 rounded border border-[#202d4a] bg-[#070c18] text-slate-100 focus:outline-none focus:border-teal-500"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1 uppercase">Case Summary / Hypothesis</label>
                <textarea
                  rows={3}
                  value={caseSummary}
                  onChange={(e) => setCaseSummary(e.target.value)}
                  className="w-full px-3 py-1.5 rounded border border-[#202d4a] bg-[#070c18] text-slate-100 focus:outline-none focus:border-teal-500 resize-none leading-relaxed"
                />
              </div>
              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowCaseModal(false)}
                  className="px-3 py-1.5 rounded border border-[#202d4a] bg-[#10172b] text-slate-400 hover:text-slate-200 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded border border-teal-500/50 bg-teal-500/20 text-teal-300 hover:bg-teal-500/30 cursor-pointer font-bold"
                >
                  Create Case & Link Alert
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Update Status Modal */}
      {statusModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="w-full max-w-md p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] shadow-2xl space-y-4 font-mono text-xs">
            <h3 className="text-sm font-semibold text-slate-100 uppercase tracking-wide">
              Update Lifecycle Status
            </h3>
            <form onSubmit={handleUpdateStatus} className="space-y-3">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1 uppercase">New Status</label>
                <select
                  value={newStatus}
                  onChange={(e) => setNewStatus(e.target.value)}
                  className="w-full px-3 py-1.5 rounded border border-[#202d4a] bg-[#070c18] text-slate-100 focus:outline-none focus:border-teal-500"
                >
                  <option value="triaged">triaged</option>
                  <option value="investigating">investigating</option>
                  <option value="escalated">escalated</option>
                  <option value="resolved">resolved</option>
                  <option value="false_positive">false_positive</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1 uppercase">Disposition Reason</label>
                <textarea
                  required
                  rows={2}
                  value={dispositionReason}
                  onChange={(e) => setDispositionReason(e.target.value)}
                  placeholder="State the investigative rationale..."
                  className="w-full px-3 py-1.5 rounded border border-[#202d4a] bg-[#070c18] text-slate-100 focus:outline-none focus:border-teal-500 resize-none"
                />
              </div>
              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setStatusModalOpen(false)}
                  className="px-3 py-1.5 rounded border border-[#202d4a] bg-[#10172b] text-slate-400 hover:text-slate-200 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded border border-amber-500/50 bg-amber-500/20 text-amber-300 hover:bg-amber-500/30 cursor-pointer font-bold"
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
