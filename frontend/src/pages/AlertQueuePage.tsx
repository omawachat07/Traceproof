import React, { useEffect, useState } from 'react';
import {
  Search,
  Filter,
  RotateCcw,
  UserCheck,
  Tag,
  ArrowUpDown,
  User,
} from 'lucide-react';
import { api } from '../api/client';
import type { AlertListItem } from '../api/types';
import { PriorityBadge } from '../components/common/PriorityBadge';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { StatusBadge } from '../components/common/StatusBadge';
import { EmptyState } from '../components/common/EmptyState';

interface AlertQueuePageProps {
  onSelectAlert: (alertId: string) => void;
  onShowToast: (message: string, type?: 'success' | 'error' | 'info') => void;
  onRefreshParent: () => void;
}

export const AlertQueuePage: React.FC<AlertQueuePageProps> = ({
  onSelectAlert,
  onShowToast,
  onRefreshParent,
}) => {
  const [alerts, setAlerts] = useState<AlertListItem[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [totalCount, setTotalCount] = useState<number>(0);

  // Filters
  const [search, setSearch] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<string>('');
  const [priorityFilter, setPriorityFilter] = useState<string>('');
  const [severityFilter, setSeverityFilter] = useState<string>('');
  const [ruleFilter, setRuleFilter] = useState<string>('');
  const [assignedFilter, setAssignedFilter] = useState<string>('');
  const [sortBy, setSortBy] = useState<string>('triggered_at');
  const [sortOrder, setSortOrder] = useState<'ASC' | 'DESC'>('DESC');

  // Quick Action Dialog States
  const [assignAlertId, setAssignAlertId] = useState<string | null>(null);
  const [analystName, setAnalystName] = useState<string>('analyst_lead');
  const [statusAlertId, setStatusAlertId] = useState<string | null>(null);
  const [newStatus, setNewStatus] = useState<string>('investigating');
  const [dispositionReason, setDispositionReason] = useState<string>('Starting forensic timeline review');

  const fetchAlerts = async () => {
    setLoading(true);
    try {
      const res = await api.listAlerts({
        status: statusFilter || undefined,
        priority: priorityFilter || undefined,
        severity: severityFilter || undefined,
        rule_id: ruleFilter || undefined,
        assigned_to: assignedFilter || undefined,
        search: search || undefined,
        sort_by: sortBy,
        sort_order: sortOrder,
        limit: 100,
      });
      setAlerts(res.alerts);
      setTotalCount(res.total_count);
    } catch (err: any) {
      onShowToast(err.message || 'Failed to fetch alert queue', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
  }, [statusFilter, priorityFilter, severityFilter, ruleFilter, assignedFilter, sortBy, sortOrder]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    fetchAlerts();
  };

  const handleResetFilters = () => {
    setSearch('');
    setStatusFilter('');
    setPriorityFilter('');
    setSeverityFilter('');
    setRuleFilter('');
    setAssignedFilter('');
    setSortBy('triggered_at');
    setSortOrder('DESC');
  };

  const handleAssignSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!assignAlertId) return;
    try {
      await api.assignAlert(assignAlertId, {
        assigned_to: analystName,
        actor: 'secops_lead',
        reason: 'Assigned from alert queue table',
      });
      onShowToast(`Alert ${assignAlertId} assigned to ${analystName}`, 'success');
      setAssignAlertId(null);
      fetchAlerts();
      onRefreshParent();
    } catch (err: any) {
      onShowToast(err.message || 'Failed to assign alert', 'error');
    }
  };

  const handleStatusSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!statusAlertId) return;
    try {
      await api.updateAlertStatus(statusAlertId, {
        status: newStatus,
        analyst: analystName,
        reason: dispositionReason,
      });
      onShowToast(`Alert ${statusAlertId} transitioned to ${newStatus}`, 'success');
      setStatusAlertId(null);
      fetchAlerts();
      onRefreshParent();
    } catch (err: any) {
      onShowToast(err.message || 'Failed to update alert status', 'error');
    }
  };

  return (
    <div className="space-y-4">
      {/* Filter and Control Bar */}
      <div className="p-4 rounded-lg border border-[#1e2a44] bg-[#0c1222] space-y-3">
        <form onSubmit={handleSearchSubmit} className="flex flex-wrap items-center gap-2">
          {/* Search Input */}
          <div className="relative flex-1 min-w-[240px]">
            <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input
              type="text"
              placeholder="Search by title, username, IP, alert ID..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full pl-9 pr-3 py-1.5 rounded-md border border-[#202d4a] bg-[#070c18] text-xs text-slate-100 placeholder-slate-400 focus:outline-none focus:border-teal-500 font-mono"
            />
          </div>

          {/* Status Filter */}
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-md border border-[#202d4a] bg-[#070c18] text-xs font-mono text-slate-300 focus:outline-none focus:border-teal-500"
          >
            <option value="">Status: All</option>
            <option value="new">new</option>
            <option value="triaged">triaged</option>
            <option value="investigating">investigating</option>
            <option value="escalated">escalated</option>
            <option value="resolved">resolved</option>
            <option value="false_positive">false_positive</option>
          </select>

          {/* Priority Filter */}
          <select
            value={priorityFilter}
            onChange={(e) => setPriorityFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-md border border-[#202d4a] bg-[#070c18] text-xs font-mono text-slate-300 focus:outline-none focus:border-teal-500"
          >
            <option value="">Priority: All</option>
            <option value="P1">P1 (Critical)</option>
            <option value="P2">P2 (High)</option>
            <option value="P3">P3 (Medium)</option>
            <option value="P4">P4 (Routine)</option>
          </select>

          {/* Severity Filter */}
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-md border border-[#202d4a] bg-[#070c18] text-xs font-mono text-slate-300 focus:outline-none focus:border-teal-500"
          >
            <option value="">Severity: All</option>
            <option value="high">HIGH</option>
            <option value="medium">MEDIUM</option>
            <option value="low">LOW</option>
          </select>

          {/* Rule Filter */}
          <select
            value={ruleFilter}
            onChange={(e) => setRuleFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-md border border-[#202d4a] bg-[#070c18] text-xs font-mono text-slate-300 focus:outline-none focus:border-teal-500"
          >
            <option value="">Rule: All</option>
            <option value="AUTH-001">AUTH-001</option>
            <option value="AUTH-002">AUTH-002</option>
            <option value="AUTH-003">AUTH-003</option>
            <option value="PROC-001">PROC-001</option>
          </select>

          {/* Assigned Filter */}
          <select
            value={assignedFilter}
            onChange={(e) => setAssignedFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-md border border-[#202d4a] bg-[#070c18] text-xs font-mono text-slate-300 focus:outline-none focus:border-teal-500"
          >
            <option value="">Assignment: All</option>
            <option value="unassigned">Unassigned</option>
          </select>

          {/* Sort Order Toggle */}
          <button
            type="button"
            onClick={() => setSortOrder(sortOrder === 'DESC' ? 'ASC' : 'DESC')}
            className="flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-[#202d4a] bg-[#070c18] text-xs font-mono text-slate-300 hover:bg-[#131b31] transition-colors cursor-pointer"
            title={`Sort Order: ${sortOrder}`}
          >
            <ArrowUpDown className="w-3.5 h-3.5 text-teal-400" />
            <span>{sortOrder}</span>
          </button>

          {/* Reset Filters */}
          <button
            type="button"
            onClick={handleResetFilters}
            className="flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-[#202d4a] bg-[#070c18] text-xs font-mono text-slate-400 hover:text-slate-200 transition-colors cursor-pointer"
            title="Reset all filters"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>RESET</span>
          </button>
        </form>
      </div>

      {/* Alert Table */}
      <div className="rounded-lg border border-[#1e2a44] bg-[#0c1222] overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-[#1c2944] bg-[#090e1a]">
          <div className="flex items-center gap-2 text-xs font-mono text-slate-300">
            <span className="font-semibold text-slate-100 uppercase tracking-wide">SOC Alert Queue</span>
            <span className="text-slate-400">({totalCount} matching filters)</span>
          </div>
        </div>

        {loading ? (
          <div className="p-12 text-center text-xs font-mono text-slate-400">
            <span className="inline-block h-2 w-2 rounded-full bg-teal-400 animate-ping mr-2" />
            Filtering alert repository...
          </div>
        ) : alerts.length === 0 ? (
          <div className="p-8">
            <EmptyState
              icon={Filter}
              title="No Alerts Found"
              description="No alerts match the currently active filter parameters. Reset your search or change the filters above."
              actionLabel="Clear Filters"
              onAction={handleResetFilters}
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="border-b border-[#1c2944] bg-[#080d1a] text-[11px] text-slate-400 uppercase tracking-wider">
                  <th className="py-2.5 px-3">Priority</th>
                  <th className="py-2.5 px-3">Alert ID / Title</th>
                  <th className="py-2.5 px-3">Rule</th>
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Target Identity</th>
                  <th className="py-2.5 px-3">Source IP</th>
                  <th className="py-2.5 px-3">Assigned Analyst</th>
                  <th className="py-2.5 px-3 text-right">Triggered (UTC)</th>
                  <th className="py-2.5 px-3 text-center">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#152035]">
                {alerts.map((alert) => (
                  <tr
                    key={alert.alert_id}
                    className="hover:bg-[#10172b] transition-colors group cursor-pointer"
                  >
                    <td className="py-2.5 px-3" onClick={() => onSelectAlert(alert.alert_id)}>
                      <PriorityBadge priority={alert.priority} reason={alert.priority_reason} />
                    </td>
                    <td className="py-2.5 px-3 max-w-[260px]" onClick={() => onSelectAlert(alert.alert_id)}>
                      <div className="font-semibold text-slate-200 group-hover:text-teal-300 transition-colors truncate">
                        {alert.title}
                      </div>
                      <div className="text-[10px] text-slate-400 truncate">{alert.alert_id}</div>
                    </td>
                    <td className="py-2.5 px-3" onClick={() => onSelectAlert(alert.alert_id)}>
                      <span className="font-bold text-teal-400">{alert.rule_id}</span>
                    </td>
                    <td className="py-2.5 px-3" onClick={() => onSelectAlert(alert.alert_id)}>
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td className="py-2.5 px-3" onClick={() => onSelectAlert(alert.alert_id)}>
                      <StatusBadge status={alert.status} />
                    </td>
                    <td className="py-2.5 px-3 text-slate-300" onClick={() => onSelectAlert(alert.alert_id)}>
                      <div className="flex items-center gap-1 truncate max-w-[120px]">
                        <User className="w-3 h-3 text-slate-400 shrink-0" />
                        <span>{alert.username}</span>
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-slate-400" onClick={() => onSelectAlert(alert.alert_id)}>
                      {alert.source_ip}
                    </td>
                    <td className="py-2.5 px-3" onClick={() => onSelectAlert(alert.alert_id)}>
                      {alert.assigned_to ? (
                        <span className="text-slate-300">{alert.assigned_to}</span>
                      ) : (
                        <span className="text-slate-400 italic">unassigned</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-right text-slate-400 text-[11px]" onClick={() => onSelectAlert(alert.alert_id)}>
                      {new Date(alert.triggered_at).toISOString().replace('.000Z', 'Z')}
                    </td>
                    <td className="py-2.5 px-3 text-center">
                      <div className="flex items-center justify-center gap-1.5">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setAssignAlertId(alert.alert_id);
                          }}
                          title="Assign Analyst"
                          className="p-1 rounded bg-[#131b31] border border-[#202d4a] hover:border-teal-500/50 hover:text-teal-300 text-slate-400 transition-colors cursor-pointer"
                        >
                          <UserCheck className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setStatusAlertId(alert.alert_id);
                            setNewStatus(alert.status === 'new' ? 'triaged' : 'investigating');
                          }}
                          title="Update Status"
                          className="p-1 rounded bg-[#131b31] border border-[#202d4a] hover:border-amber-500/50 hover:text-amber-300 text-slate-400 transition-colors cursor-pointer"
                        >
                          <Tag className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Assign Modal */}
      {assignAlertId && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
          <div className="w-full max-w-md p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] shadow-xl space-y-4 font-mono text-xs">
            <h3 className="text-sm font-semibold text-slate-100 uppercase tracking-wide">
              Assign Alert to Analyst
            </h3>
            <p className="text-slate-400 text-[11px]">
              Target Alert: <span className="text-teal-400 font-bold">{assignAlertId}</span>
              <br />
              (Note: Assigning an alert in 'new' state will auto-transition it to 'triaged').
            </p>
            <form onSubmit={handleAssignSubmit} className="space-y-3">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1 uppercase">Analyst Username</label>
                <input
                  type="text"
                  required
                  value={analystName}
                  onChange={(e) => setAnalystName(e.target.value)}
                  className="w-full px-3 py-1.5 rounded border border-[#202d4a] bg-[#070c18] text-slate-100 focus:outline-none focus:border-teal-500"
                />
              </div>
              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setAssignAlertId(null)}
                  className="px-3 py-1.5 rounded border border-[#202d4a] bg-[#10172b] text-slate-400 hover:text-slate-200 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded border border-teal-500/50 bg-teal-500/20 text-teal-300 hover:bg-teal-500/30 cursor-pointer font-bold"
                >
                  Confirm Assignment
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Update Status Modal */}
      {statusAlertId && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
          <div className="w-full max-w-md p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] shadow-xl space-y-4 font-mono text-xs">
            <h3 className="text-sm font-semibold text-slate-100 uppercase tracking-wide">
              Update Alert Lifecycle Status
            </h3>
            <p className="text-slate-400 text-[11px]">
              Target Alert: <span className="text-teal-400 font-bold">{statusAlertId}</span>
            </p>
            <form onSubmit={handleStatusSubmit} className="space-y-3">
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
                  className="w-full px-3 py-1.5 rounded border border-[#202d4a] bg-[#070c18] text-slate-100 focus:outline-none focus:border-teal-500 resize-none"
                />
              </div>
              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setStatusAlertId(null)}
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
    </div>
  );
};
