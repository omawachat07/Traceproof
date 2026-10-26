import React, { useEffect, useState } from 'react';
import {
  Search,
  Filter,
  RotateCcw,
  UserCheck,
  Tag,
  ArrowUpDown,
  User,
  ShieldAlert,
  AlertTriangle,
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
  const [error, setError] = useState<{ status?: number; message: string } | null>(null);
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
  const [analystName, setAnalystName] = useState<string>('secops_lead');
  const [statusAlertId, setStatusAlertId] = useState<string | null>(null);
  const [newStatus, setNewStatus] = useState<string>('investigating');
  const [dispositionReason, setDispositionReason] = useState<string>('Starting forensic timeline review');

  const fetchAlerts = async () => {
    setLoading(true);
    setError(null);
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
      setError(null);
    } catch (err: any) {
      const status = typeof err?.status === 'number' ? err.status : undefined;
      const message = err?.message || 'Failed to fetch alert queue';
      setError({ status, message });
      onShowToast(message, 'error');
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
        reason: 'Assigned from forensic queue',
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
      onShowToast(`Alert ${statusAlertId} status updated to ${newStatus}`, 'success');
      setStatusAlertId(null);
      fetchAlerts();
      onRefreshParent();
    } catch (err: any) {
      onShowToast(err.message || 'Failed to update alert status', 'error');
    }
  };

  return (
    <div className="space-y-4">
      {/* Header and Filter Control Bar */}
      <div className="p-4 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-[#243140] pb-3">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-[#43D4F4]" />
            <h2 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase">
              Alert Queue
            </h2>
            <span className="text-[11px] font-mono text-[#64748B]">
              ({totalCount} alerts indexed)
            </span>
          </div>
        </div>

        <form onSubmit={handleSearchSubmit} className="flex flex-wrap items-center gap-2">
          {/* Search Input */}
          <div className="relative flex-1 min-w-[220px]">
            <Search className="absolute left-3 top-2.5 h-3.5 w-3.5 text-[#64748B]" />
            <input
              type="text"
              placeholder="Search by title, user, IP, or alert ID..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full pl-9 pr-3 py-1.5 rounded border border-[#243140] bg-[#080B10] text-xs text-[#F8FAFC] placeholder-[#64748B] focus:outline-none focus:border-[#43D4F4] font-mono"
            />
          </div>

          {/* Status Filter */}
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded border border-[#243140] bg-[#080B10] text-xs font-mono text-[#E2E8F0] focus:outline-none focus:border-[#43D4F4] cursor-pointer"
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
            className="px-2.5 py-1.5 rounded border border-[#243140] bg-[#080B10] text-xs font-mono text-[#E2E8F0] focus:outline-none focus:border-[#43D4F4] cursor-pointer"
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
            className="px-2.5 py-1.5 rounded border border-[#243140] bg-[#080B10] text-xs font-mono text-[#E2E8F0] focus:outline-none focus:border-[#43D4F4] cursor-pointer"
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
            className="px-2.5 py-1.5 rounded border border-[#243140] bg-[#080B10] text-xs font-mono text-[#E2E8F0] focus:outline-none focus:border-[#43D4F4] cursor-pointer"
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
            className="px-2.5 py-1.5 rounded border border-[#243140] bg-[#080B10] text-xs font-mono text-[#E2E8F0] focus:outline-none focus:border-[#43D4F4] cursor-pointer"
          >
            <option value="">Assignment: All</option>
            <option value="unassigned">Unassigned</option>
          </select>

          {/* Sort Order Toggle */}
          <button
            type="button"
            onClick={() => setSortOrder(sortOrder === 'DESC' ? 'ASC' : 'DESC')}
            className="flex items-center gap-1.5 px-2.5 py-1.5 rounded border border-[#243140] bg-[#080B10] text-xs font-mono text-[#E2E8F0] hover:border-[#324458] transition-colors cursor-pointer"
            title={`Sort Order: ${sortOrder}`}
          >
            <ArrowUpDown className="w-3.5 h-3.5 text-[#43D4F4]" />
            <span>{sortOrder}</span>
          </button>

          {/* Reset Filters */}
          <button
            type="button"
            onClick={handleResetFilters}
            className="flex items-center gap-1 px-2.5 py-1.5 rounded border border-[#243140] bg-[#080B10] text-xs font-mono text-[#64748B] hover:text-[#E2E8F0] hover:border-[#324458] transition-colors cursor-pointer"
            title="Reset filters"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset</span>
          </button>
        </form>
      </div>

      {/* Main Alert Table */}
      <div className="rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm overflow-hidden shadow-lg">
        {loading ? (
          <div className="p-12 text-center text-xs font-mono text-[#94A3B8]">
            <span className="inline-block h-2 w-2 rounded-full bg-[#43D4F4] animate-ping mr-2" />
            Loading alerts...
          </div>
        ) : error ? (
          <div className="p-8">
            <EmptyState
              icon={AlertTriangle}
              title={
                error.status === 401
                  ? 'Authentication Required'
                  : error.status === 500
                  ? 'API Server Error (500)'
                  : !error.status
                  ? 'Backend Service Unavailable'
                  : 'Failed to Retrieve Alert Queue'
              }
              description={error.message}
              actionLabel="Retry Request"
              onAction={fetchAlerts}
            />
          </div>
        ) : alerts.length === 0 ? (
          <div className="p-8">
            <EmptyState
              icon={Filter}
              title={
                search || statusFilter || priorityFilter || severityFilter || ruleFilter || assignedFilter
                  ? 'No alerts match these filters'
                  : 'SOC Alert Queue is Empty'
              }
              description={
                search || statusFilter || priorityFilter || severityFilter || ruleFilter || assignedFilter
                  ? 'Try adjusting your filter criteria or search query to find matching alerts.'
                  : 'No security alerts are recorded in the repository. Ingest synthetic telemetry to evaluate detection rules.'
              }
              actionLabel={
                search || statusFilter || priorityFilter || severityFilter || ruleFilter || assignedFilter
                  ? 'Reset filters'
                  : undefined
              }
              onAction={
                search || statusFilter || priorityFilter || severityFilter || ruleFilter || assignedFilter
                  ? handleResetFilters
                  : undefined
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono border-collapse">
              <thead>
                <tr className="border-b border-[#243140] bg-[#080B10] text-[10px] text-[#64748B] uppercase tracking-wider">
                  <th className="py-2.5 px-3">PRIORITY</th>
                  <th className="py-2.5 px-3">ALERT ID & TITLE</th>
                  <th className="py-2.5 px-3">RULE</th>
                  <th className="py-2.5 px-3">SEVERITY</th>
                  <th className="py-2.5 px-3">STATUS</th>
                  <th className="py-2.5 px-3">TARGET IDENTITY</th>
                  <th className="py-2.5 px-3">SOURCE IP</th>
                  <th className="py-2.5 px-3">ANALYST</th>
                  <th className="py-2.5 px-3 text-right">TRIGGERED (UTC)</th>
                  <th className="py-2.5 px-3 text-center">TRIAGE</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#243140]/60">
                {alerts.map((alert) => (
                  <tr
                    key={alert.alert_id}
                    className="hover:bg-[#151E2B] transition-colors group cursor-pointer"
                  >
                    <td className="py-2.5 px-3" onClick={() => onSelectAlert(alert.alert_id)}>
                      <PriorityBadge priority={alert.priority} reason={alert.priority_reason} />
                    </td>
                    <td className="py-2.5 px-3 max-w-[240px]" onClick={() => onSelectAlert(alert.alert_id)}>
                      <div className="font-semibold text-[#F8FAFC] group-hover:text-[#43D4F4] transition-colors truncate">
                        {alert.title}
                      </div>
                      <div className="text-[10px] text-[#64748B] truncate">{alert.alert_id}</div>
                    </td>
                    <td className="py-2.5 px-3" onClick={() => onSelectAlert(alert.alert_id)}>
                      <span className="font-bold text-[#43D4F4]">{alert.rule_id}</span>
                    </td>
                    <td className="py-2.5 px-3" onClick={() => onSelectAlert(alert.alert_id)}>
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td className="py-2.5 px-3" onClick={() => onSelectAlert(alert.alert_id)}>
                      <StatusBadge status={alert.status} />
                    </td>
                    <td className="py-2.5 px-3 text-[#E2E8F0]" onClick={() => onSelectAlert(alert.alert_id)}>
                      <div className="flex items-center gap-1 truncate max-w-[120px]">
                        <User className="w-3 h-3 text-[#64748B] shrink-0" />
                        <span>{alert.username}</span>
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-[#94A3B8]" onClick={() => onSelectAlert(alert.alert_id)}>
                      {alert.source_ip ? (
                        <span>{alert.source_ip}</span>
                      ) : (
                        <span className="text-[#64748B] italic">—</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3" onClick={() => onSelectAlert(alert.alert_id)}>
                      {alert.assigned_to ? (
                        <span className="text-[#E2E8F0]">{alert.assigned_to}</span>
                      ) : (
                        <span className="text-[#64748B] italic">unassigned</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-right text-[#94A3B8] text-[11px]" onClick={() => onSelectAlert(alert.alert_id)}>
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
                          aria-label={`Assign alert ${alert.alert_id}`}
                          title="Assign Analyst"
                          className="p-1 rounded bg-[#080B10] border border-[#243140] hover:border-[#43D4F4] hover:text-[#43D4F4] text-[#94A3B8] transition-colors cursor-pointer"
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
                          aria-label={`Update status for alert ${alert.alert_id}`}
                          title="Update Status"
                          className="p-1 rounded bg-[#080B10] border border-[#243140] hover:border-[#F59E0B] hover:text-[#F59E0B] text-[#94A3B8] transition-colors cursor-pointer"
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

      {/* Modal 1: Assign Alert */}
      {assignAlertId && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="w-full max-w-md p-5 rounded-xl border border-[#243140] bg-[#101722] shadow-2xl space-y-4 font-mono text-xs">
            <h3 className="text-sm font-semibold text-[#F8FAFC] uppercase tracking-wide">
              Assign Alert
            </h3>
            <p className="text-[#94A3B8] text-[11px]">
              Target Alert: <span className="text-[#43D4F4] font-bold">{assignAlertId}</span>
              <br />
              (Note: Assigning an alert in 'new' state will auto-transition it to 'triaged').
            </p>
            <form onSubmit={handleAssignSubmit} className="space-y-3">
              <div>
                <label className="block text-[11px] text-[#94A3B8] mb-1 uppercase">Analyst Username</label>
                <input
                  type="text"
                  required
                  value={analystName}
                  onChange={(e) => setAnalystName(e.target.value)}
                  className="w-full px-3 py-1.5 rounded border border-[#243140] bg-[#080B10] text-[#F8FAFC] focus:outline-none focus:border-[#43D4F4]"
                />
              </div>
              <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#243140]">
                <button
                  type="button"
                  onClick={() => setAssignAlertId(null)}
                  className="px-3 py-1.5 rounded border border-[#243140] bg-[#080B10] text-[#94A3B8] hover:text-[#F8FAFC] cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded bg-[#43D4F4] hover:bg-[#43E7E0] text-[#080B10] font-bold cursor-pointer transition-colors"
                >
                  Confirm Assignment
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Modal 2: Update Status */}
      {statusAlertId && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="w-full max-w-md p-5 rounded-xl border border-[#243140] bg-[#101722] shadow-2xl space-y-4 font-mono text-xs">
            <h3 className="text-sm font-semibold text-[#F8FAFC] uppercase tracking-wide">
              Update Alert Status
            </h3>
            <p className="text-[#94A3B8] text-[11px]">
              Target Alert: <span className="text-[#43D4F4] font-bold">{statusAlertId}</span>
            </p>
            <form onSubmit={handleStatusSubmit} className="space-y-3">
              <div>
                <label className="block text-[11px] text-[#94A3B8] mb-1 uppercase">New Status</label>
                <select
                  value={newStatus}
                  onChange={(e) => setNewStatus(e.target.value)}
                  className="w-full px-3 py-1.5 rounded border border-[#243140] bg-[#080B10] text-[#F8FAFC] focus:outline-none focus:border-[#43D4F4]"
                >
                  <option value="triaged">triaged</option>
                  <option value="investigating">investigating</option>
                  <option value="escalated">escalated</option>
                  <option value="resolved">resolved</option>
                  <option value="false_positive">false_positive</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-[#94A3B8] mb-1 uppercase">Disposition Reason</label>
                <textarea
                  required
                  rows={2}
                  value={dispositionReason}
                  onChange={(e) => setDispositionReason(e.target.value)}
                  className="w-full px-3 py-1.5 rounded border border-[#243140] bg-[#080B10] text-[#F8FAFC] focus:outline-none focus:border-[#43D4F4] resize-none"
                />
              </div>
              <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#243140]">
                <button
                  type="button"
                  onClick={() => setStatusAlertId(null)}
                  className="px-3 py-1.5 rounded border border-[#243140] bg-[#080B10] text-[#94A3B8] hover:text-[#F8FAFC] cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded bg-[#F59E0B] hover:bg-[#F59E0B]/90 text-[#080B10] font-bold cursor-pointer transition-colors"
                >
                  Update Status
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
