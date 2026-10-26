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
  const [operatorName, setOperatorName] = useState<string>('secops_lead');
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
        operator: operatorName.trim() || 'secops_lead',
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
      {/* 1. TOP HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-5 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm">
        <div>
          <div className="flex items-center gap-2 mb-1.5">
            <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-[#71F0AB]/10 text-[#71F0AB] border border-[#71F0AB]/20">
              SAFE RESPONSE ORCHESTRATION
            </span>
            <span className="text-[10px] font-mono text-[#43D4F4]">
              ADVISORY SOC PLAYBOOKS
            </span>
          </div>
          <h1 className="text-xl font-bold font-mono tracking-tight text-[#F8FAFC]">
            Standard Incident Response Playbooks
          </h1>
          <p className="text-xs text-[#94A3B8] max-w-2xl mt-1 leading-relaxed">
            Sequential procedure pipelines with human-in-the-loop checkpoints and guaranteed zero live disruption.
          </p>
        </div>
      </div>

      {/* Strict Safety Disclaimer Banner */}
      <div className="p-4 rounded-xl bg-[#101722]/85 backdrop-blur-sm border border-[#243140] flex items-start gap-3">
        <ShieldCheck className="w-5 h-5 text-[#43D4F4] shrink-0 mt-0.5" />
        <div className="text-xs text-[#94A3B8] leading-relaxed space-y-1 font-sans">
          <p className="font-semibold text-[#E2E8F0]">
            Strict Non-Execution Safety Guardrail (Zero Live Containment)
          </p>
          <p>
            TraceProof strictly enforces lab-first incident response. All playbook steps are advisory and evaluated
            through simulation. <strong>Live network containment, user lockouts, or process killings are strictly blocked</strong>{' '}
            (<code className="font-mono text-[#43D4F4]">live_action_prevented: true</code>). Every execution requires mandatory human sign-off.
          </p>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-[#EF4444]/10 border border-[#EF4444]/20 text-[#EF4444] text-xs font-mono flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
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
        <div className="p-5 rounded-xl bg-[#101722] border border-[#71F0AB]/30 text-white space-y-4 shadow-xl">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-[#243140] pb-3">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-5 h-5 text-[#71F0AB]" />
              <div>
                <h3 className="font-bold text-[#F8FAFC] text-sm font-mono">
                  Playbook Simulation Succeeded: {latestSimResult.playbook_id}
                </h3>
                <p className="text-xs text-[#94A3B8] font-mono">
                  Run ID: <span className="text-[#71F0AB]">{latestSimResult.run_id}</span> | Target Alert:{' '}
                  <span className="text-[#43D4F4]">{latestSimResult.alert_id}</span> | Operator:{' '}
                  <span className="text-[#E2E8F0]">{latestSimResult.operator}</span>
                </p>
              </div>
            </div>
            <span className="px-2.5 py-1 rounded text-xs font-mono font-bold bg-[#71F0AB]/15 text-[#71F0AB] border border-[#71F0AB]/30 self-start sm:self-auto">
              SIMULATION VERIFIED
            </span>
          </div>

          <p className="text-xs text-[#94A3B8] italic font-mono">{latestSimResult.summary}</p>

          {/* Steps Breakdown */}
          <div className="space-y-2">
            <h4 className="text-[10px] font-mono text-[#64748B] uppercase tracking-wider">
              Step Execution &amp; Safety Verification
            </h4>
            <div className="divide-y divide-[#243140] rounded-lg border border-[#243140] bg-[#080B10] overflow-hidden">
              {latestSimResult.step_results.map((st) => (
                <div key={st.step_number} className="p-3 text-xs flex items-start justify-between gap-3 font-mono">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="font-bold text-[#71F0AB]">Step {st.step_number}:</span>
                      <span className="font-semibold text-[#E2E8F0]">{st.title}</span>
                      <span className="text-[10px] px-1.5 py-0.2 rounded bg-[#101722] border border-[#243140] text-[#94A3B8]">
                        {st.action_type}
                      </span>
                    </div>
                    <p className="text-[#94A3B8] text-[11px] leading-relaxed font-sans">{st.guidance}</p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-[#71F0AB]/10 text-[#71F0AB] border border-[#71F0AB]/20">
                      LIVE ACTION PREVENTED
                    </span>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#101722] text-[#E2E8F0] border border-[#243140]">
                      SIMULATED
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="text-[11px] font-mono text-[#43D4F4] bg-[#080B10] p-3 rounded border border-[#243140]">
            {latestSimResult.safety_disclaimer}
          </div>
        </div>
      )}

      {/* Playbooks Catalogue */}
      <div className="space-y-4">
        <div className="flex items-center justify-between border-b border-[#243140] pb-2.5">
          <div>
            <h2 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-[#71F0AB]" />
              Standard Operating Playbooks
            </h2>
            <p className="text-[11px] text-[#64748B]">
              Standardized procedure pipelines mapped to specific detection triggers
            </p>
          </div>
          <span className="text-xs font-mono text-[#64748B]">{playbooks.length} Playbooks</span>
        </div>

        {isLoading ? (
          <div className="p-8 text-center text-[#94A3B8] text-xs font-mono animate-pulse">
            LOADING PLAYBOOKS CATALOGUE...
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {playbooks.map((pb) => (
              <div
                key={pb.playbook_id}
                className="p-5 rounded-xl bg-[#101722]/85 backdrop-blur-sm border border-[#243140] hover:border-[#324458] transition flex flex-col justify-between space-y-4 shadow-sm"
              >
                <div>
                  <div className="flex items-start justify-between gap-3 mb-2">
                    <div>
                      <div className="flex items-center gap-2 mb-1">
                        <span className="text-xs font-mono font-bold text-[#71F0AB] bg-[#71F0AB]/10 px-2 py-0.5 rounded border border-[#71F0AB]/20">
                          {pb.playbook_id}
                        </span>
                        <span className="text-xs font-mono text-[#43D4F4] bg-[#43D4F4]/10 px-2 py-0.5 rounded border border-[#43D4F4]/20">
                          Target: {pb.target_rules.join(', ')}
                        </span>
                      </div>
                      <h3 className="font-bold text-[#F8FAFC] text-sm mt-1">{pb.name}</h3>
                    </div>

                    <button
                      onClick={() => handleOpenSimulate(pb)}
                      className="flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-[#43D4F4] hover:bg-[#43E7E0] text-[#080B10] font-mono text-xs font-bold transition cursor-pointer shadow-sm"
                    >
                      <Play className="w-3.5 h-3.5 fill-[#080B10]" />
                      <span>Simulate</span>
                    </button>
                  </div>

                  <p className="text-xs text-[#94A3B8] leading-relaxed mb-4">{pb.description}</p>

                  {/* Step Pipeline Preview */}
                  <div className="space-y-2">
                    <span className="text-[10px] font-mono uppercase text-[#64748B] tracking-wider">
                      Response Step Pipeline:
                    </span>
                    <div className="space-y-1.5 font-mono text-xs">
                      {pb.steps.map((st) => (
                        <div
                          key={st.step_number}
                          className="p-2.5 rounded bg-[#080B10] border border-[#243140] flex items-start gap-2.5"
                        >
                          <span className="text-[#71F0AB] font-bold shrink-0">
                            {st.step_number}.
                          </span>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-semibold text-[#E2E8F0] truncate">{st.title}</span>
                              <span className="text-[10px] px-1.5 py-0.2 rounded bg-[#101722] text-[#64748B] border border-[#243140]">
                                {st.action_type}
                              </span>
                            </div>
                            <p className="text-[11px] text-[#94A3B8] font-sans line-clamp-1 mt-0.5">{st.guidance}</p>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="pt-3 border-t border-[#243140] flex items-center justify-between text-[11px] text-[#64748B] font-mono">
                  <span>{pb.steps.length} sequential advisory steps</span>
                  <span className="text-[#71F0AB]">Human Approval Required</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Execution Run History */}
      <div className="space-y-4 pt-4">
        <div className="flex items-center justify-between border-b border-[#243140] pb-2.5">
          <div>
            <h2 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase flex items-center gap-2">
              <Clock className="w-4 h-4 text-[#64748B]" />
              Playbook Simulation Audit Log
            </h2>
            <p className="text-[11px] text-[#64748B]">
              Tamper-evident audit trail of simulated playbook executions, operators, and checkpoints
            </p>
          </div>
          <span className="text-xs font-mono text-[#64748B]">{runs.length} Recorded Runs</span>
        </div>

        {runs.length === 0 ? (
          <div className="p-8 text-center rounded-xl bg-[#101722] border border-[#243140] text-[#64748B] text-xs font-mono">
            No playbook runs executed yet. Click "Simulate" on any playbook above to run a safe execution test.
          </div>
        ) : (
          <div className="overflow-x-auto rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm shadow-lg">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-[#243140] bg-[#080B10] text-[#64748B] text-[10px] uppercase tracking-wider">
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
              <tbody className="divide-y divide-[#243140]/60">
                {runs.map((r) => (
                  <tr key={r.run_id} className="hover:bg-[#151E2B] transition">
                    <td className="p-3 text-[#E2E8F0] font-semibold">{r.run_id}</td>
                    <td className="p-3 text-[#71F0AB]">{r.playbook_id}</td>
                    <td className="p-3 text-[#43D4F4]">
                      {onViewAlertDetail ? (
                        <button
                          onClick={() => onViewAlertDetail(r.alert_id)}
                          className="hover:underline flex items-center gap-1 cursor-pointer"
                        >
                          {r.alert_id}
                          <ExternalLink className="w-3 h-3 text-[#64748B]" />
                        </button>
                      ) : (
                        r.alert_id
                      )}
                    </td>
                    <td className="p-3 text-[#E2E8F0]">{r.operator}</td>
                    <td className="p-3 text-center">
                      <span className="text-[#71F0AB] font-bold">VERIFIED</span>
                    </td>
                    <td className="p-3">
                      <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-[#71F0AB]/10 text-[#71F0AB] border border-[#71F0AB]/20">
                        {r.status}
                      </span>
                    </td>
                    <td className="p-3 font-sans text-[#94A3B8] max-w-xs truncate" title={r.summary}>
                      {r.summary}
                    </td>
                    <td className="p-3 text-right text-[#64748B]">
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
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm">
          <div className="w-full max-w-lg rounded-xl bg-[#101722] border border-[#243140] shadow-2xl p-6 space-y-5 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-[#243140] pb-3">
              <div>
                <h3 className="font-bold text-[#F8FAFC] text-sm flex items-center gap-2">
                  <Play className="w-4 h-4 fill-[#71F0AB] text-[#71F0AB]" />
                  Simulate Response: {selectedPlaybook.playbook_id}
                </h3>
                <p className="text-[11px] text-[#64748B]">{selectedPlaybook.name}</p>
              </div>
              <button
                onClick={() => setIsSimulateModalOpen(false)}
                className="text-[#64748B] hover:text-[#F8FAFC] text-lg font-mono leading-none cursor-pointer"
              >
                &times;
              </button>
            </div>

            <form onSubmit={handleExecuteSimulation} className="space-y-4">
              <div>
                <label className="block text-[11px] text-[#94A3B8] mb-1">Target Alert ID:</label>
                <div className="space-y-2">
                  <input
                    type="text"
                    placeholder="e.g. alt-de896660d1d58ce8"
                    value={targetAlertId}
                    onChange={(e) => setTargetAlertId(e.target.value)}
                    className="w-full bg-[#080B10] border border-[#243140] rounded p-2 text-xs text-[#F8FAFC] font-mono focus:outline-none focus:border-[#43D4F4]"
                    required
                  />
                  {recentAlerts.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                      <span className="text-[#64748B]">Quick select:</span>
                      {recentAlerts.slice(0, 3).map((a) => (
                        <button
                          key={a.alert_id}
                          type="button"
                          onClick={() => setTargetAlertId(a.alert_id)}
                          className="px-2 py-0.5 rounded bg-[#080B10] hover:bg-[#151E2B] text-[#94A3B8] hover:text-[#F8FAFC] border border-[#243140] cursor-pointer"
                        >
                          {a.alert_id} ({a.rule_id})
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              <div>
                <label className="block text-[11px] text-[#94A3B8] mb-1">Operating Analyst:</label>
                <input
                  type="text"
                  placeholder="e.g. secops_lead"
                  value={operatorName}
                  onChange={(e) => setOperatorName(e.target.value)}
                  className="w-full bg-[#080B10] border border-[#243140] rounded p-2 text-xs text-[#F8FAFC] font-mono focus:outline-none focus:border-[#43D4F4]"
                  required
                />
              </div>

              {/* Safety Checkbox */}
              <div className="p-3 rounded-lg bg-[#F59E0B]/10 border border-[#F59E0B]/30">
                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={humanApproved}
                    onChange={(e) => setHumanApproved(e.target.checked)}
                    className="mt-0.5 rounded border-[#243140] text-[#71F0AB] focus:ring-0 cursor-pointer"
                  />
                  <div className="text-xs text-[#F59E0B] leading-relaxed font-sans">
                    <span className="font-semibold block font-mono">
                      Analyst Sign-off &amp; Human Approval Checkpoint
                    </span>
                    I verify this simulation is executed under lab supervision. I acknowledge that all actions are
                    advisory and that live production isolation is prohibited.
                  </div>
                </label>
              </div>

              <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#243140]">
                <button
                  type="button"
                  onClick={() => setIsSimulateModalOpen(false)}
                  className="px-4 py-2 rounded border border-[#243140] bg-[#080B10] text-[#94A3B8] hover:text-[#F8FAFC] transition cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isSimulating || !humanApproved}
                  className="flex items-center gap-1.5 px-4 py-2 rounded bg-[#71F0AB] hover:bg-[#71F0AB]/90 text-[#080B10] text-xs font-bold transition disabled:opacity-50 cursor-pointer shadow-sm"
                >
                  {isSimulating ? (
                    <>
                      <RotateCcw className="w-3.5 h-3.5 animate-spin" />
                      <span>Simulating Steps...</span>
                    </>
                  ) : (
                    <>
                      <Play className="w-3.5 h-3.5 fill-[#080B10]" />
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
