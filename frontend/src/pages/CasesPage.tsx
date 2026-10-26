import React, { useEffect, useState } from 'react';
import { motion } from 'motion/react';
import {
  ShieldAlert,
  Plus,
  User,
  ArrowRight,
  FileText,
  AlertTriangle,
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
  const [statusFilter, setStatusFilter] = useState<string>('');

  // Create Case Modal
  const [showCreateModal, setShowCreateModal] = useState<boolean>(false);
  const [title, setTitle] = useState<string>('');
  const [summary, setSummary] = useState<string>('');
  const [analyst, setAnalyst] = useState<string>('secops_lead');
  const [severity, setSeverity] = useState<string>('high');

  const fetchCases = async () => {
    setLoading(true);
    try {
      const data = await api.listCases(statusFilter || undefined);
      setCases(data);
    } catch (err: any) {
      onShowToast(err.message || 'Failed to list cases', 'error');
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
      <div className="flex flex-wrap items-center justify-between gap-4 p-4 rounded-lg border border-[#1e2a44] bg-[#0c1222]">
        <div className="flex items-center gap-3">
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-3 py-1.5 rounded-md border border-[#202d4a] bg-[#070c18] text-xs font-mono text-slate-300 focus:outline-none focus:border-teal-500"
          >
            <option value="">Status: All Cases</option>
            <option value="open">open</option>
            <option value="investigating">investigating</option>
            <option value="resolved">resolved</option>
            <option value="closed">closed</option>
          </select>
          <span className="text-xs font-mono text-slate-400">
            {cases.length} case(s) found
          </span>
        </div>

        <button
          onClick={() => setShowCreateModal(true)}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-mono font-medium border border-teal-500/40 bg-teal-500/20 hover:bg-teal-500/30 text-teal-300 transition-colors cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>New Incident Case</span>
        </button>
      </div>

      {/* Cases List */}
      {loading ? (
        <div className="p-12 text-center text-xs font-mono text-slate-400">
          <span className="inline-block h-2 w-2 rounded-full bg-teal-400 animate-ping mr-2" />
          Loading incident cases...
        </div>
      ) : cases.length === 0 ? (
        <EmptyState
          icon={ShieldAlert}
          title="No Incident Cases"
          description="There are currently no active or archived incident investigation cases. Create a case manually or escalate an alert from the alert queue."
          actionLabel="Create Incident Case"
          onAction={() => setShowCreateModal(true)}
        />
      ) : (
        <div className="grid grid-cols-1 gap-4">
          {cases.map((c) => (
            <motion.div
              key={c.case_id}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              onClick={() => onSelectCase(c.case_id)}
              className="p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] hover:bg-[#10172b] hover:border-[#2b3c62] transition-all cursor-pointer group space-y-3"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-mono text-teal-400 font-bold">{c.case_id}</span>
                    <StatusBadge status={c.status} />
                    <SeverityBadge severity={c.severity} />
                  </div>
                  <h3 className="text-sm font-bold text-slate-100 group-hover:text-teal-300 transition-colors">
                    {c.title}
                  </h3>
                </div>

                <div className="flex items-center gap-1.5 text-xs text-teal-400 font-mono group-hover:translate-x-0.5 transition-transform">
                  <span>Open Investigation</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </div>
              </div>

              {c.summary && (
                <p className="text-xs text-slate-400 font-mono line-clamp-2 leading-relaxed">
                  {c.summary}
                </p>
              )}

              <div className="flex flex-wrap items-center gap-4 pt-2 border-t border-[#17223b] text-xs font-mono text-slate-400">
                <div className="flex items-center gap-1.5">
                  <AlertTriangle className="w-3.5 h-3.5 text-slate-400" />
                  <span>{c.alert_count} linked alert(s)</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <FileText className="w-3.5 h-3.5 text-slate-400" />
                  <span>{c.notes_count} analyst note(s)</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <User className="w-3.5 h-3.5 text-slate-400" />
                  <span>{c.analyst}</span>
                </div>
                <div className="ml-auto text-[11px] text-slate-400">
                  Updated: {new Date(c.updated_at).toLocaleDateString()}
                </div>
              </div>
            </motion.div>
          ))}
        </div>
      )}

      {/* New Case Modal */}
      {showCreateModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="w-full max-w-lg p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] shadow-2xl space-y-4 font-mono text-xs">
            <h3 className="text-sm font-semibold text-slate-100 uppercase tracking-wide">
              Create New Incident Investigation Case
            </h3>
            <form onSubmit={handleCreateCase} className="space-y-3">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1 uppercase">Case Title</label>
                <input
                  type="text"
                  required
                  placeholder="e.g., Investigate Credential Spray against Core Admin"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  className="w-full px-3 py-1.5 rounded border border-[#202d4a] bg-[#070c18] text-slate-100 focus:outline-none focus:border-teal-500"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1 uppercase">Severity</label>
                  <select
                    value={severity}
                    onChange={(e) => setSeverity(e.target.value)}
                    className="w-full px-3 py-1.5 rounded border border-[#202d4a] bg-[#070c18] text-slate-100 focus:outline-none focus:border-teal-500"
                  >
                    <option value="high">HIGH</option>
                    <option value="medium">MEDIUM</option>
                    <option value="low">LOW</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1 uppercase">Lead Analyst</label>
                  <input
                    type="text"
                    required
                    value={analyst}
                    onChange={(e) => setAnalyst(e.target.value)}
                    className="w-full px-3 py-1.5 rounded border border-[#202d4a] bg-[#070c18] text-slate-100 focus:outline-none focus:border-teal-500"
                  />
                </div>
              </div>

              <div>
                <label className="block text-[11px] text-slate-400 mb-1 uppercase">Investigation Hypothesis / Summary</label>
                <textarea
                  rows={3}
                  value={summary}
                  onChange={(e) => setSummary(e.target.value)}
                  placeholder="Summarize initial threat scope..."
                  className="w-full px-3 py-1.5 rounded border border-[#202d4a] bg-[#070c18] text-slate-100 focus:outline-none focus:border-teal-500 resize-none"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="px-3 py-1.5 rounded border border-[#202d4a] bg-[#10172b] text-slate-400 hover:text-slate-200 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded border border-teal-500/50 bg-teal-500/20 text-teal-300 hover:bg-teal-500/30 cursor-pointer font-bold"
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
