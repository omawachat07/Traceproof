import React, { useEffect, useState } from 'react';
import { motion } from 'motion/react';
import {
  ArrowLeft,
  Plus,
  Download,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  CaseDetailResponse,
  CaseReportResponse,
  CaseTimelineResponse,
} from '../api/types';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { PriorityBadge } from '../components/common/PriorityBadge';
import { StatusBadge } from '../components/common/StatusBadge';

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
  const [noteAnalyst, setNoteAnalyst] = useState<string>('secops_lead');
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
      onShowToast('Analyst note appended to case timeline', 'success');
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
      <div className="flex h-64 items-center justify-center font-mono text-xs text-[#94A3B8]">
        <span className="h-2 w-2 rounded-full bg-[#43D4F4] animate-ping mr-2" />
        RECONSTRUCTING INCIDENT CASE TIMELINE...
      </div>
    );
  }

  if (!caseData) {
    return (
      <div className="p-8 text-center space-y-4 font-mono text-xs">
        <p className="text-[#EF4444]">Case '{caseId}' not found.</p>
        <button
          onClick={onBack}
          className="px-3 py-1.5 rounded border border-[#243140] bg-[#101722] text-[#F8FAFC] hover:border-[#43D4F4] cursor-pointer"
        >
          Return to Cases
        </button>
      </div>
    );
  }

  const { case: c, alerts, notes } = caseData;

  return (
    <motion.div
      initial={{ opacity: 0, x: 6 }}
      animate={{ opacity: 1, x: 0 }}
      transition={{ duration: 0.15 }}
      className="space-y-6"
    >
      {/* 1. TOP BREADCRUMB & CASE STATUS */}
      <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-[#243140]">
        <div className="flex items-center gap-3">
          <button
            onClick={onBack}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono rounded border border-[#243140] bg-[#101722] text-[#F8FAFC] hover:border-[#43D4F4] transition-colors cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5 text-[#43D4F4]" />
            <span>CASES</span>
          </button>
          <div className="flex items-center gap-2">
            <span className="text-xs font-mono font-bold text-[#43D4F4] bg-[#43D4F4]/10 px-2.5 py-0.5 rounded border border-[#43D4F4]/20">
              {c.case_id}
            </span>
            <SeverityBadge severity={c.severity} />
            <StatusBadge status={c.status} />
          </div>
        </div>

        <div className="flex items-center gap-2">
          <label className="text-xs font-mono text-[#94A3B8] uppercase">Status Transition:</label>
          <select
            value={c.status}
            onChange={(e) => handleStatusChange(e.target.value)}
            className="px-3 py-1.5 rounded text-xs font-mono border border-[#243140] bg-[#101722] text-[#F8FAFC] focus:outline-none focus:border-[#43D4F4] font-bold cursor-pointer"
          >
            <option value="open">OPEN</option>
            <option value="investigating">INVESTIGATING</option>
            <option value="resolved">RESOLVED</option>
            <option value="closed">CLOSED</option>
          </select>
        </div>
      </div>

      {/* 2. CASE HEADER BANNER */}
      <div className="p-6 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-4 shadow-lg">
        <div>
          <span className="text-[10px] font-mono text-[#43D4F4] tracking-widest uppercase block mb-1">
            INCIDENT INVESTIGATION DOSSIER
          </span>
          <h2 className="text-lg font-bold text-[#F8FAFC] tracking-tight">{c.title}</h2>
          {c.summary && (
            <p className="text-xs text-[#E2E8F0] font-sans leading-relaxed mt-2 p-3.5 rounded bg-[#080B10] border border-[#243140]">
              {c.summary}
            </p>
          )}
        </div>

        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 pt-3 border-t border-[#243140]/80 font-mono text-xs">
          <div>
            <span className="text-[10px] text-[#64748B] uppercase block">Lead Analyst</span>
            <div className="text-[#F8FAFC] font-bold mt-1">{c.analyst}</div>
          </div>
          <div>
            <span className="text-[10px] text-[#64748B] uppercase block">Correlated Alerts</span>
            <div className="text-[#43D4F4] font-bold mt-1">{alerts.length} attached</div>
          </div>
          <div>
            <span className="text-[10px] text-[#64748B] uppercase block">Timeline Events</span>
            <div className="text-[#71F0AB] font-bold mt-1">{timeline?.total_events || 0} events</div>
          </div>
          <div>
            <span className="text-[10px] text-[#64748B] uppercase block">Created Timestamp</span>
            <div className="text-[#E2E8F0] mt-1">
              {new Date(c.created_at).toISOString().replace('.000Z', 'Z')}
            </div>
          </div>
        </div>
      </div>

      {/* 3. ATTACHED ALERTS ROW */}
      {alerts.length > 0 && (
        <div className="space-y-2">
          <div className="flex items-center justify-between text-xs font-mono text-[#94A3B8]">
            <span className="uppercase font-bold tracking-wider">Associated Threat Alerts ({alerts.length})</span>
            <span className="text-[10px] text-[#64748B]">Click alert to view raw event lineage</span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {alerts.map((a) => (
              <div
                key={a.alert_id}
                onClick={() => onSelectAlert(a.alert_id)}
                className="p-3.5 rounded-lg border border-[#243140] bg-[#101722]/85 backdrop-blur-sm hover:border-[#43D4F4] transition-all cursor-pointer font-mono text-xs space-y-1.5 group"
              >
                <div className="flex items-center justify-between">
                  <span className="text-[#43D4F4] font-bold">{a.alert_id}</span>
                  <PriorityBadge priority={a.priority} size="sm" />
                </div>
                <p className="text-[#F8FAFC] font-sans font-medium truncate group-hover:text-[#43D4F4] transition-colors">
                  {a.title}
                </p>
                <div className="flex items-center justify-between text-[11px] text-[#64748B] pt-1 border-t border-[#243140]/60">
                  <span>Target: {a.username}</span>
                  <span>IP: {a.source_ip}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 4. INVESTIGATION TABS */}
      <div className="space-y-4">
        {/* Tab Headers */}
        <div className="flex border-b border-[#243140] gap-2">
          <button
            onClick={() => setActiveTab('timeline')}
            className={`px-4 py-2.5 text-xs font-mono font-semibold uppercase tracking-wider border-b-2 transition-colors cursor-pointer ${
              activeTab === 'timeline'
                ? 'border-[#43D4F4] text-[#43D4F4] bg-[#101722]/85'
                : 'border-transparent text-[#94A3B8] hover:text-[#F8FAFC]'
            }`}
          >
            Chronological Timeline ({timeline?.events.length || 0})
          </button>
          <button
            onClick={() => setActiveTab('notes')}
            className={`px-4 py-2.5 text-xs font-mono font-semibold uppercase tracking-wider border-b-2 transition-colors cursor-pointer ${
              activeTab === 'notes'
                ? 'border-[#71F0AB] text-[#71F0AB] bg-[#101722]/85'
                : 'border-transparent text-[#94A3B8] hover:text-[#F8FAFC]'
            }`}
          >
            Analyst Notes ({notes.length})
          </button>
          <button
            onClick={() => {
              setActiveTab('report');
              if (!report) handleLoadReport('markdown');
            }}
            className={`px-4 py-2.5 text-xs font-mono font-semibold uppercase tracking-wider border-b-2 transition-colors cursor-pointer ${
              activeTab === 'report'
                ? 'border-[#43E7E0] text-[#43E7E0] bg-[#101722]/85'
                : 'border-transparent text-[#94A3B8] hover:text-[#F8FAFC]'
            }`}
          >
            Incident Report
          </button>
        </div>

        {/* TAB 1: CHRONOLOGICAL TIMELINE */}
        {activeTab === 'timeline' && (
          <div className="p-6 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-4">
            <div className="flex items-center justify-between border-b border-[#243140] pb-2.5">
              <div>
                <h3 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase">
                  Multi-Alert Evidence Timeline
                </h3>
                <p className="text-[11px] text-[#64748B]">
                  Correlated chronological stream with microsecond tie-breaking and linked rule tags
                </p>
              </div>
              <span className="text-[10px] font-mono text-[#71F0AB]">TIE-BROKEN CHRONOLOGY</span>
            </div>

            {!timeline || timeline.events.length === 0 ? (
              <p className="text-xs font-mono text-[#64748B] p-4 text-center">
                No events associated with this investigation case yet.
              </p>
            ) : (
              <div className="relative border-l border-[#243140] ml-3 pl-6 space-y-4 font-mono text-xs">
                {timeline.events.map((ev) => (
                  <div key={ev.event_id} className="relative group">
                    {/* Node Dot */}
                    <div className="absolute -left-[31px] top-2 h-2.5 w-2.5 rounded-full border border-[#43D4F4] bg-[#080B10] group-hover:bg-[#43D4F4] transition-colors" />

                    <div className="p-4 rounded-lg border border-[#243140] bg-[#080B10] space-y-2.5 hover:border-[#324458] transition-colors">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="text-[#43D4F4] font-bold">{ev.event_id}</span>
                          <span className="text-[#71F0AB] uppercase font-semibold text-[11px]">
                            {ev.event_type}
                          </span>
                          <span
                            className={`px-1.5 py-0.2 rounded text-[10px] uppercase font-bold ${
                              ev.status === 'success'
                                ? 'bg-[#71F0AB]/10 text-[#71F0AB]'
                                : 'bg-[#EF4444]/10 text-[#EF4444]'
                            }`}
                          >
                            {ev.status}
                          </span>
                        </div>
                        <span className="text-[#94A3B8] text-[11px]">
                          {new Date(ev.timestamp).toISOString().replace('.000Z', 'Z')}
                        </span>
                      </div>

                      <div className="flex flex-wrap items-center gap-4 text-[#94A3B8] text-[11px] border-t border-[#243140]/60 pt-2">
                        <span>User: <strong className="text-[#F8FAFC]">{ev.user}</strong></span>
                        <span>IP: <strong className="text-[#F8FAFC]">{ev.source_ip}</strong></span>
                        {ev.linked_rule_ids?.length > 0 && (
                          <div className="flex items-center gap-1">
                            <span className="text-[#64748B]">Triggered:</span>
                            {ev.linked_rule_ids.map((r) => (
                              <span key={r} className="px-1.5 py-0.2 rounded bg-[#101722] text-[#43D4F4] border border-[#243140] text-[10px]">
                                {r}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>

                      {ev.details && Object.keys(ev.details).length > 0 && (
                        <div className="p-2 rounded bg-[#04060A] border border-[#243140] text-[10px] text-[#64748B] overflow-x-auto">
                          {JSON.stringify(ev.details)}
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* TAB 2: ANALYST INVESTIGATION NOTES */}
        {activeTab === 'notes' && (
          <div className="p-6 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-5">
            <div className="flex items-center justify-between border-b border-[#243140] pb-2.5">
              <div>
                <h3 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase">
                  Append-Only Analyst Notes Feed
                </h3>
                <p className="text-[11px] text-[#64748B]">
                  Collaborative forensic commentary, external intelligence lookups, and mitigation records
                </p>
              </div>
            </div>

            {/* Note Input Form */}
            <form onSubmit={handleAddNote} className="space-y-3 p-4 rounded-lg border border-[#243140] bg-[#080B10]">
              <div className="flex items-center justify-between">
                <label className="text-[11px] font-mono text-[#94A3B8] uppercase">Add Investigation Note</label>
                <div className="flex items-center gap-1.5 text-xs font-mono">
                  <span className="text-[#64748B]">Author:</span>
                  <input
                    type="text"
                    value={noteAnalyst}
                    onChange={(e) => setNoteAnalyst(e.target.value)}
                    className="px-2 py-0.5 rounded border border-[#243140] bg-[#101722] text-[#F8FAFC] text-xs font-mono"
                  />
                </div>
              </div>
              <textarea
                required
                rows={3}
                placeholder="Document forensic findings, user verification calls, firewall blocks, or remediation..."
                value={newNoteContent}
                onChange={(e) => setNewNoteContent(e.target.value)}
                className="w-full px-3 py-2 rounded border border-[#243140] bg-[#101722] text-[#F8FAFC] text-xs font-mono focus:outline-none focus:border-[#43D4F4] resize-none"
              />
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={submittingNote}
                  className="flex items-center gap-1.5 px-4 py-2 rounded bg-[#43D4F4] hover:bg-[#43E7E0] text-[#080B10] font-mono text-xs font-bold transition-colors cursor-pointer disabled:opacity-50"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>{submittingNote ? 'Appending...' : 'Append Note'}</span>
                </button>
              </div>
            </form>

            {/* Notes List */}
            <div className="space-y-3 font-mono text-xs">
              {notes.length === 0 ? (
                <p className="text-[#64748B] text-center p-4">No notes recorded yet for this case.</p>
              ) : (
                notes.map((n) => (
                  <div key={n.note_id} className="p-4 rounded-lg border border-[#243140] bg-[#080B10] space-y-1.5">
                    <div className="flex items-center justify-between text-[11px]">
                      <div className="flex items-center gap-2">
                        <span className="font-bold text-[#71F0AB]">{n.analyst}</span>
                        <span className="text-[10px] text-[#64748B]">({n.note_id})</span>
                      </div>
                      <span className="text-[#64748B]">
                        {new Date(n.created_at).toLocaleString()}
                      </span>
                    </div>
                    <p className="text-[#E2E8F0] font-sans text-xs leading-relaxed whitespace-pre-wrap">
                      {n.content}
                    </p>
                  </div>
                ))
              )}
            </div>
          </div>
        )}

        {/* TAB 3: REPRODUCIBLE INCIDENT REPORT */}
        {activeTab === 'report' && (
          <div className="p-6 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#243140] pb-3">
              <div>
                <h3 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase">
                  Incident Report Generator
                </h3>
                <p className="text-[11px] text-[#64748B]">
                  Deterministic forensic report compilation in Markdown or structured JSON
                </p>
              </div>

              <div className="flex items-center gap-2">
                <button
                  onClick={() => handleLoadReport('markdown')}
                  className={`px-3 py-1.5 rounded text-xs font-mono border transition-colors cursor-pointer ${
                    reportFormat === 'markdown'
                      ? 'bg-[#43D4F4]/10 text-[#43D4F4] border-[#43D4F4]/40 font-bold'
                      : 'border-[#243140] bg-[#080B10] text-[#94A3B8]'
                  }`}
                >
                  Markdown (.md)
                </button>
                <button
                  onClick={() => handleLoadReport('json')}
                  className={`px-3 py-1.5 rounded text-xs font-mono border transition-colors cursor-pointer ${
                    reportFormat === 'json'
                      ? 'bg-[#43D4F4]/10 text-[#43D4F4] border-[#43D4F4]/40 font-bold'
                      : 'border-[#243140] bg-[#080B10] text-[#94A3B8]'
                  }`}
                >
                  JSON (.json)
                </button>
                {report && (
                  <button
                    onClick={handleDownloadFile}
                    className="flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-[#71F0AB] hover:bg-[#71F0AB]/90 text-[#080B10] font-mono text-xs font-bold transition-colors cursor-pointer shadow-sm"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Download {reportFormat.toUpperCase()}</span>
                  </button>
                )}
              </div>
            </div>

            {loadingReport ? (
              <div className="p-12 text-center font-mono text-xs text-[#94A3B8]">
                COMPILING FORENSIC INCIDENT REPORT...
              </div>
            ) : report ? (
              <div className="space-y-2">
                <span className="text-[10px] font-mono text-[#64748B] block">
                  Export Document: {report.filename}
                </span>
                <pre className="p-4 rounded-lg border border-[#243140] bg-[#080B10] text-xs font-mono text-[#E2E8F0] overflow-x-auto max-h-[500px] leading-relaxed select-all">
                  {report.content}
                </pre>
              </div>
            ) : (
              <div className="p-8 text-center text-xs font-mono text-[#64748B]">
                Click 'Markdown' or 'JSON' above to compile the report.
              </div>
            )}
          </div>
        )}
      </div>
    </motion.div>
  );
};
