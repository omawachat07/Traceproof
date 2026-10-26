import React, { useEffect, useState } from 'react';
import { motion } from 'motion/react';
import {
  FolderOpen,
  Plus,
  User,
  ArrowRight,
  FileText,
  AlertTriangle,
  Shield,
} from 'lucide-react';
import { api } from '../api/client';
import type { CaseItem } from '../api/types';
import { StatusBadge } from '../components/common/StatusBadge';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { EmptyState } from '../components/common/EmptyState';

interface CasesPageProps {
  onSelectCase: (caseId: string) => void;
  onShowToast: (message: string, type?: 'success' | 'error' | 'info') => void;
  onRefreshParent: () => void;
}

export const CasesPage: React.FC<CasesPageProps> = ({
  onSelectCase,
  onShowToast,
  onRefreshParent,
}) => {
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<{ status?: number; message: string } | null>(null);
  const [statusFilter, setStatusFilter] = useState<string>('');

  // Create Case Modal
  const [showCreateModal, setShowCreateModal] = useState<boolean>(false);
  const [title, setTitle] = useState<string>('');
  const [summary, setSummary] = useState<string>('');
  const [analyst, setAnalyst] = useState<string>('secops_lead');
  const [severity, setSeverity] = useState<string>('high');

  const fetchCases = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.listCases(statusFilter || undefined);
      setCases(data);
      setError(null);
    } catch (err: any) {
      const status = typeof err?.status === 'number' ? err.status : undefined;
      const message = err?.message || 'Failed to list cases';
      setError({ status, message });
      onShowToast(message, 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchCases();
  }, [statusFilter]);

  const handleCreateCase = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await api.createCase({
        title,
        summary,
        analyst,
        severity,
      });
      onShowToast(`Case created: ${res.case_id}`, 'success');
      setShowCreateModal(false);
      setTitle('');
      setSummary('');
      fetchCases();
      onRefreshParent();
      onSelectCase(res.case_id);
    } catch (err: any) {
      onShowToast(err.message || 'Failed to create case', 'error');
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Controls Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4 p-4 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm">
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2">
            <FolderOpen className="w-4 h-4 text-[#43D4F4]" />
            <h2 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase">
              Incident Cases
            </h2>
          </div>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-3 py-1.5 rounded border border-[#243140] bg-[#080B10] text-xs font-mono text-[#E2E8F0] focus:outline-none focus:border-[#43D4F4] cursor-pointer"
          >
            <option value="">Status: All Cases</option>
            <option value="open">open</option>
            <option value="investigating">investigating</option>
            <option value="resolved">resolved</option>
            <option value="closed">closed</option>
          </select>
          <span className="text-xs font-mono text-[#64748B]">
            ({cases.length} cases)
          </span>
        </div>

        <button
          onClick={() => setShowCreateModal(true)}
          className="flex items-center gap-1.5 px-3.5 py-1.5 rounded text-xs font-mono font-bold bg-[#43D4F4] hover:bg-[#43E7E0] text-[#080B10] transition-colors cursor-pointer shadow-sm"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>New Case</span>
        </button>
      </div>

      {/* Case Cards Grid */}
      {loading ? (
        <div className="p-12 text-center text-xs font-mono text-[#94A3B8]">
          <span className="inline-block h-2 w-2 rounded-full bg-[#43D4F4] animate-ping mr-2" />
          Loading cases...
        </div>
      ) : error ? (
        <EmptyState
          icon={AlertTriangle}
          title={
            error.status === 401
              ? 'Authentication Required'
              : error.status === 500
              ? 'API Server Error (500)'
              : !error.status
              ? 'Backend Service Unavailable'
              : 'Failed to Retrieve Cases'
          }
          description={error.message}
          actionLabel="Retry Request"
          onAction={fetchCases}
        />
      ) : cases.length === 0 ? (
        <EmptyState
          icon={AlertTriangle}
          title={statusFilter ? 'No cases match this status' : 'No Investigation Cases Recorded'}
          description={
            statusFilter
              ? 'There are currently no investigation cases matching the selected status filter.'
              : 'No incident investigation cases are currently recorded in the repository.'
          }
          actionLabel="Create Case"
          onAction={() => setShowCreateModal(true)}
        />
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
          {cases.map((c) => (
            <motion.div
              key={c.case_id}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.15 }}
              onClick={() => onSelectCase(c.case_id)}
              className="flex flex-col justify-between p-5 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm hover:border-[#324458] hover:bg-[#151E2B]/85 transition-all cursor-pointer group shadow-sm space-y-4"
            >
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-mono font-bold text-[#43D4F4] bg-[#43D4F4]/10 px-2 py-0.5 rounded border border-[#43D4F4]/20">
                    {c.case_id}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <SeverityBadge severity={c.severity} />
                    <StatusBadge status={c.status} />
                  </div>
                </div>

                <h3 className="font-semibold text-sm text-[#F8FAFC] group-hover:text-[#43D4F4] transition-colors line-clamp-1">
                  {c.title}
                </h3>

                <p className="text-xs text-[#94A3B8] line-clamp-2 leading-relaxed">
                  {c.summary || 'Investigation initialized from security alert correlation.'}
                </p>
              </div>

              <div className="pt-3 border-t border-[#243140] space-y-2.5 font-mono text-xs">
                <div className="flex items-center justify-between text-[#94A3B8] text-[11px]">
                  <div className="flex items-center gap-1">
                    <User className="w-3 h-3 text-[#64748B]" />
                    <span>{c.analyst}</span>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className="flex items-center gap-1 text-[#43D4F4]">
                      <Shield className="w-3 h-3" />
                      {c.alert_count} alert(s)
                    </span>
                    <span className="flex items-center gap-1 text-[#71F0AB]">
                      <FileText className="w-3 h-3" />
                      {c.notes_count} note(s)
                    </span>
                  </div>
                </div>

                <div className="flex items-center justify-between text-[10px] text-[#64748B] pt-1 border-t border-[#243140]/60">
                  <span>Updated: {new Date(c.updated_at).toLocaleDateString()}</span>
                  <span className="flex items-center gap-1 text-[#43D4F4] group-hover:underline">
                    View Case <ArrowRight className="w-3 h-3" />
                  </span>
                </div>
              </div>
            </motion.div>
          ))}
        </div>
      )}

      {/* CREATE CASE MODAL */}
      {showCreateModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="w-full max-w-lg p-6 rounded-xl border border-[#243140] bg-[#101722] shadow-2xl space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-[#243140] pb-3">
              <h3 className="text-sm font-semibold text-[#F8FAFC] uppercase tracking-wide flex items-center gap-2">
                <Plus className="w-4 h-4 text-[#43D4F4]" />
                New Incident Case
              </h3>
              <button
                onClick={() => setShowCreateModal(false)}
                className="text-[#64748B] hover:text-[#F8FAFC] text-lg font-mono leading-none cursor-pointer"
              >
                &times;
              </button>
            </div>

            <form onSubmit={handleCreateCase} className="space-y-3">
              <div>
                <label className="block text-[11px] text-[#94A3B8] mb-1 uppercase">Case Title</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Unauthorized Lateral Access Investigation"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  className="w-full px-3 py-2 rounded border border-[#243140] bg-[#080B10] text-[#F8FAFC] focus:outline-none focus:border-[#43D4F4]"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-[#94A3B8] mb-1 uppercase">Lead Analyst</label>
                  <input
                    type="text"
                    required
                    value={analyst}
                    onChange={(e) => setAnalyst(e.target.value)}
                    className="w-full px-3 py-2 rounded border border-[#243140] bg-[#080B10] text-[#F8FAFC] focus:outline-none focus:border-[#43D4F4]"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-[#94A3B8] mb-1 uppercase">Initial Severity</label>
                  <select
                    value={severity}
                    onChange={(e) => setSeverity(e.target.value)}
                    className="w-full px-3 py-2 rounded border border-[#243140] bg-[#080B10] text-[#F8FAFC] focus:outline-none focus:border-[#43D4F4] cursor-pointer"
                  >
                    <option value="high">HIGH</option>
                    <option value="medium">MEDIUM</option>
                    <option value="low">LOW</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-[11px] text-[#94A3B8] mb-1 uppercase">Executive Investigation Summary</label>
                <textarea
                  required
                  rows={3}
                  placeholder="State the observed incident scope, impacted entities, and investigative focus..."
                  value={summary}
                  onChange={(e) => setSummary(e.target.value)}
                  className="w-full px-3 py-2 rounded border border-[#243140] bg-[#080B10] text-[#F8FAFC] focus:outline-none focus:border-[#43D4F4] resize-none"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#243140]">
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="px-4 py-2 rounded border border-[#243140] bg-[#080B10] text-[#94A3B8] hover:text-[#F8FAFC] cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded bg-[#43D4F4] hover:bg-[#43E7E0] text-[#080B10] font-bold cursor-pointer transition-colors"
                >
                  Create Case
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
