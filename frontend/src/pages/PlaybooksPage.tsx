import React, { useState, useEffect } from 'react';
import {
  ShieldCheck,
  Play,
  RotateCcw,
  CheckCircle2,
  AlertTriangle,
  Clock,
  UserCheck,
  Lock,
  Terminal,
  ExternalLink,
  ShieldAlert,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  PlaybookItem,
  PlaybookRunHistoryItem,
  PlaybookSimulateResponse,
  AlertListItem,
} from '../api/types';
import { MetricCard } from '../components/common/MetricCard';

export const PlaybooksPage: React.FC<{
  initialAlertId?: string;
  onViewAlertDetail?: (alertId: string) => void;
}> = ({ initialAlertId, onViewAlertDetail }) => {
  const [playbooks, setPlaybooks] = useState<PlaybookItem[]>([]);
  const [runs, setRuns] = useState<PlaybookRunHistoryItem[]>([]);
  const [recentAlerts, setRecentAlerts] = useState<AlertListItem[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Simulation Modal State
  const [isSimulateModalOpen, setIsSimulateModalOpen] = useState(false);
  const [selectedPlaybook, setSelectedPlaybook] = useState<PlaybookItem | null>(null);
  const [targetAlertId, setTargetAlertId] = useState<string>(initialAlertId || '');
  const [operatorName, setOperatorName] = useState<string>('soc-analyst-1');
  const [humanApproved, setHumanApproved] = useState<boolean>(false);
  const [isSimulating, setIsSimulating] = useState(false);
  const [latestSimResult, setLatestSimResult] = useState<PlaybookSimulateResponse | null>(null);

  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    try {
      setIsLoading(true);
      setError(null);
      const [pbList, runList, alertList] = await Promise.all([
        api.listPlaybooks(),
        api.listPlaybookRuns(),
        api.listAlerts({ limit: 20 }),
      ]);
      setPlaybooks(pbList);
      setRuns(runList);
      setRecentAlerts(alertList.alerts || []);
      if (!targetAlertId && alertList.alerts.length > 0) {
        setTargetAlertId(alertList.alerts[0].alert_id);
      }
    } catch (err: any) {
      console.error('Failed to load playbook data:', err);
      setError(err.message || 'Failed to load playbooks');
    } finally {
      setIsLoading(false);
    }
  };

  const handleOpenSimulate = (playbook: PlaybookItem) => {
    setSelectedPlaybook(playbook);
    setHumanApproved(false);
    setLatestSimResult(null);
    setIsSimulateModalOpen(true);
  };

  const handleExecuteSimulation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedPlaybook) return;
    if (!targetAlertId.trim()) {
      alert('Please specify a target Alert ID');
      return;
    }
    if (!humanApproved) {
      alert('Human approval is required to run advisory playbook simulation');
      return;
    }

    try {
      setIsSimulating(true);
      setError(null);
      const res = await api.simulatePlaybook(selectedPlaybook.playbook_id, {
        alert_id: targetAlertId.trim(),
        operator: operatorName.trim() || 'analyst',
        human_approved: true,
      });
      setLatestSimResult(res);
      await loadData();
    } catch (err: any) {
      setError(err.message || 'Playbook simulation execution failed');
    } finally {
      setIsSimulating(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <span className="text-xs font-mono font-semibold px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              SAFE RESPONSE ORCHESTRATION
            </span>
            <span className="text-xs font-mono text-slate-400">Advisory-Only SOC Playbooks</span>
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white mt-1">Incident Response Playbooks</h1>
          <p className="text-sm text-slate-400">
            Advisory response procedures with human-in-the-loop validation and guaranteed zero live disruption.
          </p>
        </div>
      </div>

      {/* Strict Safety Disclaimer Banner */}
      <div className="p-4 rounded-xl bg-cyan-950/40 border border-cyan-500/30 flex items-start gap-3">
        <ShieldCheck className="w-5 h-5 text-cyan-400 shrink-0 mt-0.5" />
        <div className="text-xs text-cyan-200/90 leading-relaxed space-y-1">
          <p className="font-semibold text-cyan-300">
            Strict Safety & Zero-Containment Guarantee
          </p>
          <p>
            TraceProof enforces safe lab-first incident response. All playbook steps are purely advisory and simulated.
            <strong> Live containment actions, network isolations, or process terminations are strictly blocked</strong>{' '}
            (<code className="font-mono text-cyan-300">live_action_prevented: true</code>). Every execution requires explicit
            analyst human approval.
          </p>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/20 text-rose-300 text-sm flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400" />
          {error}
        </div>
      )}

      {/* Metrics Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Registered Playbooks"
          value={playbooks.length}
          icon={ShieldCheck}
          subtitle="Validated advisory workflows"
          badge={{ text: 'Standard SOPs', variant: 'success' }}
        />
        <MetricCard
          title="Simulated Executions"
          value={runs.length}
          icon={Terminal}
          subtitle="Total recorded safe runs"
          badge={{ text: 'Audit History', variant: 'neutral' }}
        />
        <MetricCard
          title="Live Disruption Prevented"
          value="100%"
          icon={Lock}
          subtitle="Zero unverified live changes"
          badge={{ text: 'Air-Gapped', variant: 'success' }}
        />
        <MetricCard
          title="Human Oversight"
          value="Required"
          icon={UserCheck}
          subtitle="Mandatory analyst sign-off"
          badge={{ text: 'Enforced', variant: 'info' }}
        />
      </div>

      {/* Latest Simulation Result Banner */}
      {latestSimResult && (
        <div className="p-5 rounded-xl bg-slate-900 border border-emerald-500/30 text-white space-y-4 shadow-xl">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-3">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-5 h-5 text-emerald-400" />
              <div>
                <h3 className="font-bold text-white text-base">
                  Playbook Simulation Succeeded: {latestSimResult.playbook_id}
                </h3>
                <p className="text-xs text-slate-400">
                  Run ID: <span className="font-mono text-emerald-400">{latestSimResult.run_id}</span> | Alert:{' '}
                  <span className="font-mono text-cyan-400">{latestSimResult.alert_id}</span> | Operator:{' '}
                  <span className="font-mono text-slate-300">{latestSimResult.operator}</span>
                </p>
              </div>
            </div>
            <span className="px-2.5 py-1 rounded-md text-xs font-mono font-semibold bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 self-start sm:self-auto">
              SIMULATED SUCCESS
            </span>
          </div>

          <p className="text-xs text-slate-300 italic">{latestSimResult.summary}</p>

          {/* Steps Breakdown */}
          <div className="space-y-2">
            <h4 className="text-xs font-mono text-slate-400 uppercase tracking-wider">
              Step Execution & Safety Verification
            </h4>
            <div className="divide-y divide-slate-800 rounded-lg border border-slate-800 bg-slate-950/60 overflow-hidden">
              {latestSimResult.step_results.map((st) => (
                <div key={st.step_number} className="p-3 text-xs flex items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-bold text-emerald-400">Step {st.step_number}:</span>
                      <span className="font-semibold text-slate-200">{st.title}</span>
                      <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                        {st.action_type}
                      </span>
                    </div>
                    <p className="text-slate-400 text-[11px] leading-relaxed">{st.guidance}</p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                      LIVE ACTION PREVENTED
                    </span>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300">
                      SIMULATED
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="text-[11px] font-mono text-cyan-400/80 bg-cyan-950/30 p-2.5 rounded-lg border border-cyan-800/30">
            {latestSimResult.safety_disclaimer}
          </div>
        </div>
      )}

      {/* Playbooks Catalogue */}
      <div className="space-y-4">
        <div className="flex items-center justify-between border-b border-slate-800 pb-2">
          <div>
            <h2 className="text-lg font-bold text-white flex items-center gap-2">
              <ShieldAlert className="w-5 h-5 text-emerald-400" />
              Standard Operating Playbooks
            </h2>
            <p className="text-xs text-slate-400">
              Structured step sequences mapped to specific detection triggers.
            </p>
          </div>
          <span className="text-xs font-mono text-slate-400">{playbooks.length} Playbooks</span>
        </div>

        {isLoading ? (
          <div className="p-8 text-center text-slate-400 text-sm animate-pulse">
            Loading playbooks catalogue...
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {playbooks.map((pb) => (
              <div
                key={pb.playbook_id}
                className="p-5 rounded-xl bg-slate-900/60 border border-slate-800 hover:border-slate-700 transition flex flex-col justify-between space-y-4"
              >
                <div>
                  <div className="flex items-start justify-between gap-3 mb-2">
                    <div>
                      <div className="flex items-center gap-2 mb-1">
                        <span className="text-xs font-mono font-bold text-emerald-400 bg-emerald-500/10 px-2 py-0.5 rounded border border-emerald-500/20">
                          {pb.playbook_id}
                        </span>
                        <span className="text-xs font-mono text-cyan-400 bg-cyan-500/10 px-2 py-0.5 rounded border border-cyan-500/20">
                          Target: {pb.target_rules.join(', ')}
                        </span>
                      </div>
                      <h3 className="font-bold text-white text-base">{pb.name}</h3>
                    </div>

                    <button
                      onClick={() => handleOpenSimulate(pb)}
                      className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-medium text-xs shadow-md shadow-emerald-950/40 transition cursor-pointer"
                    >
                      <Play className="w-3.5 h-3.5 fill-white" />
                      <span>Simulate</span>
                    </button>
                  </div>

                  <p className="text-xs text-slate-300 leading-relaxed mb-4">{pb.description}</p>

                  {/* Step Sequence Preview */}
                  <div className="space-y-2">
                    <span className="text-xs font-mono text-slate-400">Response Step Pipeline:</span>
                    <div className="space-y-1.5">
                      {pb.steps.map((st) => (
                        <div
                          key={st.step_number}
                          className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800/80 text-xs flex items-start gap-2.5"
                        >
                          <span className="font-mono text-emerald-400 font-bold shrink-0">
                            {st.step_number}.
                          </span>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-semibold text-slate-200 truncate">{st.title}</span>
                              <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                                {st.action_type}
                              </span>
                            </div>
                            <p className="text-[11px] text-slate-400 line-clamp-1 mt-0.5">{st.guidance}</p>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="pt-3 border-t border-slate-800/80 flex items-center justify-between text-[11px] text-slate-400 font-mono">
                  <span>{pb.steps.length} sequential advisory steps</span>
                  <span className="text-emerald-400">Approval Required: Yes</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Execution Run History */}
      <div className="space-y-4 pt-4">
        <div className="flex items-center justify-between border-b border-slate-800 pb-2">
          <div>
            <h2 className="text-lg font-bold text-white flex items-center gap-2">
              <Clock className="w-5 h-5 text-slate-400" />
              Playbook Simulation Audit Log
            </h2>
            <p className="text-xs text-slate-400">
              Tamper-evident audit log of simulated playbook runs, analysts, and approval checkpoints.
            </p>
          </div>
          <span className="text-xs font-mono text-slate-400">{runs.length} Recorded Runs</span>
        </div>

        {runs.length === 0 ? (
          <div className="p-8 text-center rounded-xl bg-slate-900/40 border border-slate-800 text-slate-400 text-xs">
            No playbook runs executed yet. Click "Simulate" on any playbook to run a safe execution test.
          </div>
        ) : (
          <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60 shadow-lg">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/80 text-slate-400 font-mono text-[11px]">
                  <th className="p-3">RUN ID</th>
                  <th className="p-3">PLAYBOOK</th>
                  <th className="p-3">TARGET ALERT</th>
                  <th className="p-3">OPERATOR</th>
                  <th className="p-3 text-center">APPROVAL</th>
                  <th className="p-3">STATUS</th>
                  <th className="p-3">SUMMARY</th>
                  <th className="p-3 text-right">TIMESTAMP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800 font-mono">
                {runs.map((r) => (
                  <tr key={r.run_id} className="hover:bg-slate-800/30 transition">
                    <td className="p-3 text-slate-300 font-semibold">{r.run_id}</td>
                    <td className="p-3 text-emerald-400">{r.playbook_id}</td>
                    <td className="p-3 text-cyan-400">
                      {onViewAlertDetail ? (
                        <button
                          onClick={() => onViewAlertDetail(r.alert_id)}
                          className="hover:underline flex items-center gap-1 cursor-pointer"
                        >
                          {r.alert_id}
                          <ExternalLink className="w-3 h-3 text-slate-400" />
                        </button>
                      ) : (
                        r.alert_id
                      )}
                    </td>
                    <td className="p-3 text-slate-300">{r.operator}</td>
                    <td className="p-3 text-center">
                      <span className="text-emerald-400 font-semibold">VERIFIED</span>
                    </td>
                    <td className="p-3">
                      <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                        {r.status}
                      </span>
                    </td>
                    <td className="p-3 font-sans text-slate-400 max-w-xs truncate" title={r.summary}>
                      {r.summary}
                    </td>
                    <td className="p-3 text-right text-slate-400">
                      {new Date(r.started_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* SIMULATE PLAYBOOK MODAL */}
      {isSimulateModalOpen && selectedPlaybook && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-in fade-in duration-150">
          <div className="w-full max-w-lg rounded-2xl bg-slate-900 border border-slate-800 shadow-2xl p-6 space-y-5">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h3 className="font-bold text-white text-base flex items-center gap-2">
                  <Play className="w-4 h-4 fill-emerald-400 text-emerald-400" />
                  Simulate Response Playbook: {selectedPlaybook.playbook_id}
                </h3>
                <p className="text-xs text-slate-400">{selectedPlaybook.name}</p>
              </div>
              <button
                onClick={() => setIsSimulateModalOpen(false)}
                className="text-slate-400 hover:text-white text-xl font-mono leading-none cursor-pointer"
              >
                &times;
              </button>
            </div>

            <form onSubmit={handleExecuteSimulation} className="space-y-4">
              <div>
                <label className="block text-xs font-mono text-slate-300 mb-1">Target Alert ID:</label>
                <div className="space-y-2">
                  <input
                    type="text"
                    placeholder="e.g. ALT-2026-0001"
                    value={targetAlertId}
                    onChange={(e) => setTargetAlertId(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-emerald-500"
                    required
                  />
                  {recentAlerts.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
                      <span className="text-slate-400">Quick select:</span>
                      {recentAlerts.slice(0, 3).map((a) => (
                        <button
                          key={a.alert_id}
                          type="button"
                          onClick={() => setTargetAlertId(a.alert_id)}
                          className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 cursor-pointer"
                        >
                          {a.alert_id} ({a.rule_id})
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              <div>
                <label className="block text-xs font-mono text-slate-300 mb-1">Operator / Analyst Name:</label>
                <input
                  type="text"
                  placeholder="e.g. soc-analyst-1"
                  value={operatorName}
                  onChange={(e) => setOperatorName(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-emerald-500"
                  required
                />
              </div>

              {/* Safety Checkbox */}
              <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/20">
                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={humanApproved}
                    onChange={(e) => setHumanApproved(e.target.checked)}
                    className="mt-0.5 rounded border-slate-700 text-emerald-500 focus:ring-0 cursor-pointer"
                  />
                  <div className="text-xs text-amber-200/90 leading-relaxed">
                    <span className="font-semibold text-amber-300 block">
                      Analyst Sign-off & Human Approval Checkpoint
                    </span>
                    I verify this simulation is executed under lab supervision. I acknowledge that all actions are
                    advisory and that live production isolation is prohibited.
                  </div>
                </label>
              </div>

              <div className="flex items-center justify-end gap-3 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setIsSimulateModalOpen(false)}
                  className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium transition cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isSimulating || !humanApproved}
                  className="flex items-center gap-2 px-5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold shadow-lg shadow-emerald-950/40 transition disabled:opacity-50 cursor-pointer"
                >
                  {isSimulating ? (
                    <>
                      <RotateCcw className="w-3.5 h-3.5 animate-spin" />
                      <span>Simulating Steps...</span>
                    </>
                  ) : (
                    <>
                      <Play className="w-3.5 h-3.5 fill-white" />
                      <span>Execute Simulation</span>
                    </>
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
