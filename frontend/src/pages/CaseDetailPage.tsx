import React, { useEffect, useState } from 'react';
import { motion } from 'motion/react';
import {
  ArrowLeft,
  FileText,
  Plus,
  Download,
  Calendar,
  MessageSquare,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  CaseDetailResponse,
  CaseReportResponse,
  CaseTimelineResponse,
} from '../api/types';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { PriorityBadge } from '../components/common/PriorityBadge';

interface CaseDetailPageProps {
  caseId: string;
  onBack: () => void;
  onSelectAlert: (alertId: string) => void;
  onShowToast: (message: string, type?: 'success' | 'error' | 'info') => void;
  onRefreshParent: () => void;
}

export const CaseDetailPage: React.FC<CaseDetailPageProps> = ({
  caseId,
  onBack,
  onSelectAlert,
  onShowToast,
  onRefreshParent,
}) => {
  const [caseData, setCaseData] = useState<CaseDetailResponse | null>(null);
  const [timeline, setTimeline] = useState<CaseTimelineResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [activeTab, setActiveTab] = useState<'timeline' | 'notes' | 'report'>('timeline');

  // Add Note state
  const [newNoteContent, setNewNoteContent] = useState<string>('');
  const [noteAnalyst, setNoteAnalyst] = useState<string>('secops_analyst');
  const [submittingNote, setSubmittingNote] = useState<boolean>(false);

  // Report state
  const [report, setReport] = useState<CaseReportResponse | null>(null);
  const [reportFormat, setReportFormat] = useState<'markdown' | 'json'>('markdown');
  const [loadingReport, setLoadingReport] = useState<boolean>(false);

  const fetchCaseDetails = async () => {
    setLoading(true);
    try {
      const [detailRes, timelineRes] = await Promise.all([
        api.getCaseDetail(caseId),
        api.getCaseTimeline(caseId),
      ]);
      setCaseData(detailRes);
      setTimeline(timelineRes);
    } catch (err: any) {
      onShowToast(err.message || 'Failed to fetch case details', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchCaseDetails();
  }, [caseId]);

  const handleStatusChange = async (newStatus: string) => {
    if (!caseData) return;
    try {
      await api.updateCaseStatus(caseId, newStatus);
      onShowToast(`Case status updated to ${newStatus}`, 'success');
      fetchCaseDetails();
      onRefreshParent();
    } catch (err: any) {
      onShowToast(err.message || 'Failed to update case status', 'error');
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newNoteContent.trim()) return;
    setSubmittingNote(true);
    try {
      await api.addCaseNote(caseId, {
        content: newNoteContent.trim(),
        analyst: noteAnalyst,
      });
      onShowToast('Analyst note appended to case', 'success');
      setNewNoteContent('');
      fetchCaseDetails();
      onRefreshParent();
    } catch (err: any) {
      onShowToast(err.message || 'Failed to add note', 'error');
    } finally {
      setSubmittingNote(false);
    }
  };

  const handleLoadReport = async (fmt: 'markdown' | 'json') => {
    setLoadingReport(true);
    setReportFormat(fmt);
    try {
      const rep = await api.getCaseReport(caseId, fmt);
      setReport(rep);
    } catch (err: any) {
      onShowToast(err.message || 'Failed to generate incident report', 'error');
    } finally {
      setLoadingReport(false);
    }
  };

  const handleDownloadFile = () => {
    if (!report) return;
    const blob = new Blob([report.content], {
      type: reportFormat === 'markdown' ? 'text/markdown' : 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = report.filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    onShowToast(`Downloaded ${report.filename}`, 'info');
  };

  if (loading) {
    return (
      <div className="flex h-64 items-center justify-center font-mono text-xs text-slate-400">
        <span className="h-2 w-2 rounded-full bg-teal-400 animate-ping mr-2" />
        Loading incident investigation case...
      </div>
    );
  }

  if (!caseData) {
    return (
      <div className="p-8 text-center space-y-4 font-mono text-xs">
        <p className="text-red-400">Case '{caseId}' not found.</p>
        <button
          onClick={onBack}
          className="px-3 py-1.5 rounded border border-[#202d4a] bg-[#10172b] text-slate-300 hover:text-white"
        >
          Return to Cases
        </button>
      </div>
    );
  }

  const { case: c, alerts, notes } = caseData;

  return (
    <motion.div
      initial={{ opacity: 0, x: 8 }}
      animate={{ opacity: 1, x: 0 }}
      transition={{ duration: 0.2 }}
      className="space-y-6"
    >
      {/* Breadcrumb Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-[#1c2944]">
        <div className="flex items-center gap-3">
          <button
            onClick={onBack}
            className="flex items-center gap-1.5 px-2.5 py-1 text-xs font-mono rounded border border-[#1e2a44] bg-[#0c1222] text-slate-300 hover:bg-[#131b31] transition-colors cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>CASES</span>
          </button>
          <div className="flex items-center gap-2">
            <span className="text-xs font-mono font-bold text-teal-400">{c.case_id}</span>
            <SeverityBadge severity={c.severity} />
          </div>
        </div>

        <div className="flex items-center gap-2">
          <label className="text-xs font-mono text-slate-400 uppercase">Status:</label>
          <select
            value={c.status}
            onChange={(e) => handleStatusChange(e.target.value)}
            className="px-3 py-1.5 rounded text-xs font-mono border border-[#202d4a] bg-[#070c18] text-slate-200 focus:outline-none focus:border-teal-500 font-bold"
          >
            <option value="open">OPEN</option>
            <option value="investigating">INVESTIGATING</option>
            <option value="resolved">RESOLVED</option>
            <option value="closed">CLOSED</option>
          </select>
        </div>
      </div>

      {/* Case Overview Card */}
      <div className="p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] space-y-4">
        <div>
          <h2 className="text-lg font-bold text-slate-100 tracking-tight">{c.title}</h2>
          {c.summary && (
            <p className="text-xs text-slate-300 font-mono leading-relaxed mt-2 p-3 rounded bg-[#080d19] border border-[#18233b]">
              {c.summary}
            </p>
          )}
        </div>

        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 pt-3 border-t border-[#18233b] font-mono text-xs text-slate-400">
          <div>
            <span className="text-[10px] uppercase">Assigned Lead</span>
            <div className="text-slate-200 font-bold mt-0.5">{c.analyst}</div>
          </div>
          <div>
            <span className="text-[10px] uppercase">Correlated Alerts</span>
            <div className="text-slate-200 font-bold mt-0.5">{alerts.length}</div>
          </div>
          <div>
            <span className="text-[10px] uppercase">Evidence Events</span>
            <div className="text-slate-200 font-bold mt-0.5">{timeline?.total_events || 0}</div>
          </div>
          <div>
            <span className="text-[10px] uppercase">Created (UTC)</span>
            <div className="text-slate-200 mt-0.5">
              {new Date(c.created_at).toISOString().replace('.000Z', 'Z')}
            </div>
          </div>
        </div>
      </div>

      {/* Linked Alerts Strip */}
      <div className="p-4 rounded-lg border border-[#1e2a44] bg-[#0c1222] space-y-2">
        <h3 className="text-xs font-semibold tracking-wider text-slate-300 uppercase">
          Attached Security Alerts ({alerts.length})
        </h3>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3 font-mono text-xs">
          {alerts.map((a) => (
            <div
              key={a.alert_id}
              onClick={() => onSelectAlert(a.alert_id)}
              className="p-3 rounded border border-[#18233b] bg-[#090f1d] hover:bg-[#10172b] hover:border-teal-500/40 transition-colors cursor-pointer space-y-1"
            >
              <div className="flex items-center justify-between">
                <span className="font-bold text-teal-400">{a.rule_id}</span>
                <PriorityBadge priority={a.priority} size="sm" />
              </div>
              <p className="text-slate-200 font-medium truncate">{a.title}</p>
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>{a.username}</span>
                <span>{a.source_ip}</span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="flex items-center gap-2 border-b border-[#1c2944] pb-2 font-mono text-xs">
        <button
          onClick={() => setActiveTab('timeline')}
          className={`flex items-center gap-1.5 px-3 py-1.5 rounded transition-colors cursor-pointer ${
            activeTab === 'timeline'
              ? 'bg-teal-500/15 text-teal-300 border border-teal-500/30'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Calendar className="w-3.5 h-3.5" />
          <span>Evidence Timeline ({timeline?.total_events || 0})</span>
        </button>

        <button
          onClick={() => setActiveTab('notes')}
          className={`flex items-center gap-1.5 px-3 py-1.5 rounded transition-colors cursor-pointer ${
            activeTab === 'notes'
              ? 'bg-teal-500/15 text-teal-300 border border-teal-500/30'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <MessageSquare className="w-3.5 h-3.5" />
          <span>Analyst Notes ({notes.length})</span>
        </button>

        <button
          onClick={() => {
            setActiveTab('report');
            if (!report) handleLoadReport('markdown');
          }}
          className={`flex items-center gap-1.5 px-3 py-1.5 rounded transition-colors cursor-pointer ${
            activeTab === 'report'
              ? 'bg-teal-500/15 text-teal-300 border border-teal-500/30'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <FileText className="w-3.5 h-3.5" />
          <span>Incident Report</span>
        </button>
      </div>

      {/* TAB CONTENT: Evidence Timeline */}
      {activeTab === 'timeline' && (
        <div className="p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold tracking-wider text-slate-300 uppercase">
              Chronological Evidence Timeline
            </h3>
            <span className="text-[11px] font-mono text-slate-400">
              Correlated across all {alerts.length} attached alerts
            </span>
          </div>

          {!timeline || timeline.events.length === 0 ? (
            <p className="text-xs font-mono text-slate-400">No events associated with this case.</p>
          ) : (
            <div className="relative border-l border-[#1e2a44] ml-3 pl-6 space-y-4 font-mono text-xs">
              {timeline.events.map((ev) => (
                <div key={ev.event_id} className="relative group">
                  {/* Timeline Node dot */}
                  <div className="absolute -left-[31px] top-1.5 h-2.5 w-2.5 rounded-full border border-teal-400 bg-[#060911] group-hover:bg-teal-400 transition-colors" />

                  <div className="p-3 rounded border border-[#18233b] bg-[#080d1a] space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="text-teal-400 font-bold">{ev.event_id}</span>
                        <span className="text-slate-300 uppercase font-semibold">{ev.event_type}</span>
                        <span
                          className={`px-1.5 py-0.2 rounded text-[10px] uppercase font-bold border ${
                            ev.status === 'success'
                              ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                              : 'bg-red-500/10 text-red-400 border-red-500/30'
                          }`}
                        >
                          {ev.status}
                        </span>
                      </div>
                      <span className="text-slate-400 text-[11px]">
                        {new Date(ev.timestamp).toISOString().replace('.000Z', 'Z')}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-4 text-[11px] text-slate-400">
                      <span>User: <strong className="text-slate-200">{ev.user}</strong></span>
                      <span>Action: <strong className="text-slate-200">{ev.action}</strong></span>
                      <span>IP: <strong className="text-slate-200">{ev.source_ip}</strong></span>
                    </div>

                    {ev.details && Object.keys(ev.details).length > 0 && (
                      <div className="pt-2 border-t border-[#151f34] text-[11px] text-slate-400 font-mono">
                        {ev.details.command_line && (
                          <p className="truncate">
                            <span className="text-slate-400">CMD:</span>{' '}
                            <span className="text-amber-300">{ev.details.command_line}</span>
                          </p>
                        )}
                        {ev.details.failure_reason && (
                          <p>
                            <span className="text-slate-400">Reason:</span>{' '}
                            <span className="text-red-300">{ev.details.failure_reason}</span>
                          </p>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB CONTENT: Analyst Notes */}
      {activeTab === 'notes' && (
        <div className="p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] space-y-6">
          <h3 className="text-xs font-semibold tracking-wider text-slate-300 uppercase">
            Append-Only Analyst Notes ({notes.length})
          </h3>

          {/* New Note Form */}
          <form onSubmit={handleAddNote} className="space-y-3 font-mono text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
              <div className="sm:col-span-1">
                <label className="block text-[11px] text-slate-400 uppercase mb-1">Analyst</label>
                <input
                  type="text"
                  required
                  value={noteAnalyst}
                  onChange={(e) => setNoteAnalyst(e.target.value)}
                  className="w-full px-3 py-1.5 rounded border border-[#202d4a] bg-[#070c18] text-slate-100 focus:outline-none focus:border-teal-500"
                />
              </div>
              <div className="sm:col-span-3">
                <label className="block text-[11px] text-slate-400 uppercase mb-1">Note Content</label>
                <textarea
                  required
                  rows={3}
                  placeholder="Record investigative findings, IOC analysis, hypothesis updates..."
                  value={newNoteContent}
                  onChange={(e) => setNewNoteContent(e.target.value)}
                  className="w-full px-3 py-1.5 rounded border border-[#202d4a] bg-[#070c18] text-slate-100 focus:outline-none focus:border-teal-500 resize-none leading-relaxed"
                />
              </div>
            </div>
            <div className="flex justify-end">
              <button
                type="submit"
                disabled={submittingNote}
                className="flex items-center gap-1.5 px-4 py-1.5 rounded border border-teal-500/50 bg-teal-500/20 text-teal-300 hover:bg-teal-500/30 cursor-pointer font-bold disabled:opacity-50"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Append Note</span>
              </button>
            </div>
          </form>

          {/* Notes Log */}
          <div className="space-y-3 font-mono text-xs pt-4 border-t border-[#18233b]">
            {notes.length === 0 ? (
              <p className="text-slate-400">No notes appended to this case yet.</p>
            ) : (
              notes.map((n) => (
                <div key={n.note_id} className="p-3.5 rounded border border-[#1a253e] bg-[#080d19] space-y-1.5">
                  <div className="flex items-center justify-between text-slate-400 text-[11px]">
                    <span className="font-bold text-teal-400">{n.analyst}</span>
                    <span>{new Date(n.created_at).toISOString().replace('.000Z', 'Z')}</span>
                  </div>
                  <p className="text-slate-200 leading-relaxed whitespace-pre-wrap">{n.content}</p>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* TAB CONTENT: Incident Report */}
      {activeTab === 'report' && (
        <div className="p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] space-y-4 font-mono text-xs">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <button
                onClick={() => handleLoadReport('markdown')}
                className={`px-3 py-1 rounded border transition-colors cursor-pointer ${
                  reportFormat === 'markdown'
                    ? 'bg-teal-500/20 border-teal-500/50 text-teal-300'
                    : 'bg-[#10172b] border-[#202d4a] text-slate-400'
                }`}
              >
                Markdown View
              </button>
              <button
                onClick={() => handleLoadReport('json')}
                className={`px-3 py-1 rounded border transition-colors cursor-pointer ${
                  reportFormat === 'json'
                    ? 'bg-teal-500/20 border-teal-500/50 text-teal-300'
                    : 'bg-[#10172b] border-[#202d4a] text-slate-400'
                }`}
              >
                JSON View
              </button>
            </div>

            {report && (
              <button
                onClick={handleDownloadFile}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded border border-teal-500/50 bg-teal-500/20 text-teal-300 hover:bg-teal-500/30 cursor-pointer font-bold"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export {report.filename}</span>
              </button>
            )}
          </div>

          {loadingReport ? (
            <div className="p-8 text-center text-slate-400">Generating report...</div>
          ) : report ? (
            <pre className="p-4 rounded border border-[#18233b] bg-[#060a14] text-slate-200 overflow-x-auto max-h-[500px] leading-relaxed whitespace-pre-wrap">
              {report.content}
            </pre>
          ) : null}
        </div>
      )}
    </motion.div>
  );
};
