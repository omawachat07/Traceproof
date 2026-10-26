import React, { useState, useEffect } from 'react';
import {
  Database,
  UploadCloud,
  PlusCircle,
  CheckCircle2,
  AlertTriangle,
  Clock,
  RefreshCw,
  HardDrive,
  FileCheck2,
  FileX2,
  ArrowRight,
} from 'lucide-react';
import { api } from '../api/client';
import type { SourceItem, IngestionRunItem, IngestFileResponse } from '../api/types';
import { MetricCard } from '../components/common/MetricCard';

export const TelemetrySourcesPage: React.FC<{
  onViewAlerts?: () => void;
}> = ({ onViewAlerts }) => {
  const [sources, setSources] = useState<SourceItem[]>([]);
  const [runs, setRuns] = useState<IngestionRunItem[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Ingestion Modal State
  const [isIngestModalOpen, setIsIngestModalOpen] = useState(false);
  const [targetSourceId, setTargetSourceId] = useState<string>('auth-collector-01');
  const [ingestMode, setIngestMode] = useState<'preset' | 'upload'>('preset');
  const [selectedPreset, setSelectedPreset] = useState<string>('auth_bruteforce');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isSubmittingIngest, setIsSubmittingIngest] = useState(false);
  const [ingestResult, setIngestResult] = useState<IngestFileResponse | null>(null);

  // Register Modal State
  const [isRegisterModalOpen, setIsRegisterModalOpen] = useState(false);
  const [newSourceId, setNewSourceId] = useState('');
  const [newSourceName, setNewSourceName] = useState('');
  const [newSourceType, setNewSourceType] = useState('auth_log');
  const [newSourceFormat, setNewSourceFormat] = useState('json');
  const [newSourceDesc, setNewSourceDesc] = useState('');
  const [isRegistering, setIsRegistering] = useState(false);

  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    try {
      setIsLoading(true);
      setError(null);
      const sourceList = await api.listSources();
      setSources(sourceList);

      // Fetch runs for the first few sources or active ones
      if (sourceList.length > 0) {
        const allRuns: IngestionRunItem[] = [];
        for (const s of sourceList.slice(0, 5)) {
          try {
            const sRuns = await api.listSourceRuns(s.source_id);
            allRuns.push(...sRuns);
          } catch {
            // ignore empty run lists
          }
        }
        allRuns.sort((a, b) => new Date(b.started_at).getTime() - new Date(a.started_at).getTime());
        setRuns(allRuns);
        if (!targetSourceId && sourceList[0]) {
          setTargetSourceId(sourceList[0].source_id);
        }
      }
    } catch (err: any) {
      console.error('Failed to load telemetry sources:', err);
      setError(err.message || 'Failed to load telemetry sources');
    } finally {
      setIsLoading(false);
    }
  };

  const handleOpenIngest = (sourceId?: string) => {
    if (sourceId) {
      setTargetSourceId(sourceId);
    } else if (sources.length > 0 && !targetSourceId) {
      setTargetSourceId(sources[0].source_id);
    }
    setIngestResult(null);
    setIsIngestModalOpen(true);
  };

  const handleExecuteIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetSourceId) {
      alert('Please select a target log source');
      return;
    }

    try {
      setIsSubmittingIngest(true);
      setError(null);

      let res: IngestFileResponse;
      if (ingestMode === 'preset') {
        res = await api.ingestSourceTelemetry(targetSourceId, { samplePreset: selectedPreset });
      } else {
        if (!selectedFile) {
          alert('Please select a .json or .jsonl file to upload');
          return;
        }
        res = await api.ingestSourceTelemetry(targetSourceId, { file: selectedFile });
      }

      setIngestResult(res);
      await loadData();
    } catch (err: any) {
      setError(err.message || 'Ingestion failed');
    } finally {
      setIsSubmittingIngest(false);
    }
  };

  const handleRegisterSource = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newSourceId.trim() || !newSourceName.trim()) {
      alert('Source ID and Name are required');
      return;
    }

    try {
      setIsRegistering(true);
      await api.registerSource({
        source_id: newSourceId.trim(),
        source_name: newSourceName.trim(),
        source_type: newSourceType,
        format: newSourceFormat,
        description: newSourceDesc.trim(),
      });
      setIsRegisterModalOpen(false);
      setNewSourceId('');
      setNewSourceName('');
      setNewSourceDesc('');
      await loadData();
    } catch (err: any) {
      alert(err.message || 'Failed to register source');
    } finally {
      setIsRegistering(false);
    }
  };

  // Compute aggregated ingestion telemetry
  const totalAccepted = runs.reduce((acc, r) => acc + (r.accepted_count || 0), 0);
  const totalDuplicates = runs.reduce((acc, r) => acc + (r.duplicates_count || 0), 0);
  const totalMalformed = runs.reduce((acc, r) => acc + (r.malformed_count || 0), 0);

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <span className="text-xs font-mono font-semibold px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
              TELEMETRY & INGESTION
            </span>
            <span className="text-xs font-mono text-slate-400">Idempotent Log Pipeline</span>
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white mt-1">Telemetry Sources & Ingestion</h1>
          <p className="text-sm text-slate-400">
            Register log sources, ingest synthetic security datasets, and trigger detection evaluation runs.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={() => setIsRegisterModalOpen(true)}
            className="flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-medium text-xs border border-slate-700 transition cursor-pointer"
          >
            <PlusCircle className="w-4 h-4 text-slate-400" />
            Register Source
          </button>
          <button
            onClick={() => handleOpenIngest()}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-medium text-sm shadow-lg shadow-cyan-950/40 transition cursor-pointer"
          >
            <UploadCloud className="w-4 h-4" />
            Ingest Telemetry
          </button>
        </div>
      </div>

      {/* Scope Disclaimer */}
      <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 flex items-start gap-3">
        <Database className="w-5 h-5 text-cyan-400 shrink-0 mt-0.5" />
        <div className="text-xs text-slate-300 leading-relaxed space-y-1">
          <p className="font-semibold text-white">Idempotent Ingestion & Storage Pipeline</p>
          <p>
            Ingested records are parsed, validated, and normalized to UTC timestamps. Duplicate event IDs are safely
            ignored via idempotent SQLite inserts. Evaluating an ingested batch immediately runs registered detection
            rules and persists alerts.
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
          title="Registered Sources"
          value={sources.length}
          icon={HardDrive}
          subtitle="Configured telemetry pipelines"
          badge={{ text: 'Active Feeds', variant: 'info' }}
        />
        <MetricCard
          title="Accepted Events"
          value={totalAccepted.toLocaleString()}
          icon={FileCheck2}
          subtitle="Normalized & persisted to SQLite"
          badge={{ text: 'Ingested', variant: 'success' }}
        />
        <MetricCard
          title="Deduplicated Events"
          value={totalDuplicates.toLocaleString()}
          icon={RefreshCw}
          subtitle="Duplicate IDs safely handled"
          badge={{ text: 'Idempotent', variant: 'neutral' }}
        />
        <MetricCard
          title="Malformed / Rejected"
          value={totalMalformed.toLocaleString()}
          icon={FileX2}
          subtitle="Invalid schema or unparseable"
          badge={
            totalMalformed > 0
              ? { text: 'Schema Errors', variant: 'warning' }
              : { text: 'Zero Errors', variant: 'success' }
          }
        />
      </div>

      {/* Ingestion Result Success Banner */}
      {ingestResult && (
        <div className="p-5 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-200 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-5 h-5 text-emerald-400" />
              <h3 className="font-bold text-white text-base">Ingestion Completed Successfully</h3>
            </div>
            <span className="text-xs font-mono text-emerald-400 bg-emerald-500/20 px-2 py-0.5 rounded">
              RUN: {ingestResult.run_id}
            </span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
            <div className="p-2.5 rounded bg-slate-950/60 border border-emerald-500/20">
              <span className="text-slate-400 block">Accepted Events:</span>
              <span className="text-emerald-400 font-bold text-sm">+{ingestResult.accepted_count}</span>
            </div>
            <div className="p-2.5 rounded bg-slate-950/60 border border-emerald-500/20">
              <span className="text-slate-400 block">Duplicates Filtered:</span>
              <span className="text-slate-300 font-bold text-sm">{ingestResult.duplicates_count}</span>
            </div>
            <div className="p-2.5 rounded bg-slate-950/60 border border-emerald-500/20">
              <span className="text-slate-400 block">Malformed Records:</span>
              <span className="text-slate-300 font-bold text-sm">{ingestResult.malformed_count}</span>
            </div>
            <div className="p-2.5 rounded bg-slate-950/60 border border-emerald-500/20">
              <span className="text-slate-400 block">Alerts Generated:</span>
              <span className="text-rose-400 font-bold text-sm">+{ingestResult.alerts_generated}</span>
            </div>
          </div>

          <div className="flex items-center justify-between text-xs pt-1">
            <p className="text-slate-300">{ingestResult.message}</p>
            {ingestResult.alerts_generated > 0 && onViewAlerts && (
              <button
                onClick={onViewAlerts}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-medium text-xs transition cursor-pointer"
              >
                <span>View Generated Alerts</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>
      )}

      {/* Sources Listing */}
      <div className="space-y-4">
        <div className="flex items-center justify-between border-b border-slate-800 pb-2">
          <div>
            <h2 className="text-lg font-bold text-white flex items-center gap-2">
              <HardDrive className="w-5 h-5 text-cyan-400" />
              Registered Telemetry Sources
            </h2>
            <p className="text-xs text-slate-400">
              Configured log ingest endpoints with format contracts and health statuses.
            </p>
          </div>
          <span className="text-xs font-mono text-slate-400">{sources.length} Sources</span>
        </div>

        {isLoading ? (
          <div className="p-8 text-center text-slate-400 text-sm animate-pulse">
            Loading telemetry sources...
          </div>
        ) : sources.length === 0 ? (
          <div className="p-8 text-center rounded-xl bg-slate-900/40 border border-slate-800 text-slate-400 text-sm">
            No telemetry sources registered yet. Click "Register Source" to add one.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {sources.map((s) => (
              <div
                key={s.source_id}
                className="p-5 rounded-xl bg-slate-900/60 border border-slate-800 hover:border-slate-700 transition space-y-4 flex flex-col justify-between"
              >
                <div>
                  <div className="flex items-start justify-between gap-2 mb-2">
                    <div>
                      <span className="text-xs font-mono font-bold text-cyan-400 bg-cyan-500/10 px-2 py-0.5 rounded border border-cyan-500/20">
                        {s.source_id}
                      </span>
                      <h3 className="font-semibold text-white text-base mt-1.5">{s.source_name}</h3>
                    </div>
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-mono bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                      <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                      {s.most_recent_status || 'active'}
                    </span>
                  </div>

                  <p className="text-xs text-slate-400 leading-relaxed min-h-[36px]">
                    {s.description || 'Raw security event collector feed.'}
                  </p>

                  <div className="grid grid-cols-2 gap-2 text-xs font-mono mt-3">
                    <div className="p-2 rounded bg-slate-950/60 border border-slate-800/80">
                      <span className="text-slate-400 text-[10px] block">TYPE</span>
                      <span className="text-slate-300">{s.source_type}</span>
                    </div>
                    <div className="p-2 rounded bg-slate-950/60 border border-slate-800/80">
                      <span className="text-slate-400 text-[10px] block">FORMAT</span>
                      <span className="text-slate-300 uppercase">{s.format}</span>
                    </div>
                  </div>
                </div>

                <div className="pt-3 border-t border-slate-800/80 flex items-center justify-between">
                  <span className="text-[11px] text-slate-400 font-mono">
                    Registered: {new Date(s.registered_at).toLocaleDateString()}
                  </span>
                  <button
                    onClick={() => handleOpenIngest(s.source_id)}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 text-cyan-300 font-medium text-xs border border-cyan-500/30 transition cursor-pointer"
                  >
                    <UploadCloud className="w-3.5 h-3.5" />
                    <span>Ingest Here</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Ingestion Runs History */}
      <div className="space-y-4 pt-4">
        <div className="flex items-center justify-between border-b border-slate-800 pb-2">
          <div>
            <h2 className="text-lg font-bold text-white flex items-center gap-2">
              <Clock className="w-5 h-5 text-slate-400" />
              Ingestion Execution Telemetry
            </h2>
            <p className="text-xs text-slate-400">
              Deterministic log parsing run history, event counts, and deduplication audit records.
            </p>
          </div>
          <span className="text-xs font-mono text-slate-400">{runs.length} Recorded Runs</span>
        </div>

        {runs.length === 0 ? (
          <div className="p-8 text-center rounded-xl bg-slate-900/40 border border-slate-800 text-slate-400 text-xs">
            No ingestion runs recorded yet. Use the "Ingest Telemetry" button above to ingest sample datasets.
          </div>
        ) : (
          <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60 shadow-lg">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/80 text-slate-400 font-mono text-[11px]">
                  <th className="p-3">RUN ID</th>
                  <th className="p-3">SOURCE ID</th>
                  <th className="p-3">FILE / PRESET</th>
                  <th className="p-3 text-center text-emerald-400">ACCEPTED</th>
                  <th className="p-3 text-center text-slate-400">DUPLICATES</th>
                  <th className="p-3 text-center text-rose-400">MALFORMED</th>
                  <th className="p-3">STATUS</th>
                  <th className="p-3 text-right">TIMESTAMP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800 font-mono">
                {runs.map((r) => (
                  <tr key={r.run_id} className="hover:bg-slate-800/30 transition">
                    <td className="p-3 text-slate-300 font-semibold">{r.run_id}</td>
                    <td className="p-3 text-cyan-400">{r.source_id || 'n/a'}</td>
                    <td className="p-3 text-slate-400 max-w-xs truncate" title={r.file_path}>
                      {r.file_path}
                    </td>
                    <td className="p-3 text-center text-emerald-400 font-semibold">+{r.accepted_count}</td>
                    <td className="p-3 text-center text-slate-400">{r.duplicates_count}</td>
                    <td className="p-3 text-center">
                      <span className={r.malformed_count > 0 ? 'text-rose-400 font-bold' : 'text-slate-400'}>
                        {r.malformed_count}
                      </span>
                    </td>
                    <td className="p-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                          r.status === 'success' || r.status === 'completed'
                            ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                            : 'bg-rose-500/10 text-rose-400 border border-rose-500/20'
                        }`}
                      >
                        {r.status}
                      </span>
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

      {/* MODAL 1: Ingest Telemetry */}
      {isIngestModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-in fade-in duration-150">
          <div className="w-full max-w-lg rounded-2xl bg-slate-900 border border-slate-800 shadow-2xl p-6 space-y-5">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h3 className="font-bold text-white text-lg flex items-center gap-2">
                  <UploadCloud className="w-5 h-5 text-cyan-400" />
                  Ingest Security Telemetry
                </h3>
                <p className="text-xs text-slate-400">
                  Select a registered source and feed synthetic log telemetry.
                </p>
              </div>
              <button
                onClick={() => setIsIngestModalOpen(false)}
                className="text-slate-400 hover:text-white text-xl font-mono leading-none cursor-pointer"
              >
                &times;
              </button>
            </div>

            <form onSubmit={handleExecuteIngest} className="space-y-4">
              <div>
                <label className="block text-xs font-mono text-slate-300 mb-1">Target Source:</label>
                <select
                  value={targetSourceId}
                  onChange={(e) => setTargetSourceId(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
                >
                  {sources.map((s) => (
                    <option key={s.source_id} value={s.source_id}>
                      {s.source_id} — {s.source_name} ({s.format})
                    </option>
                  ))}
                </select>
              </div>

              {/* Mode Toggle */}
              <div>
                <label className="block text-xs font-mono text-slate-300 mb-1">Ingestion Mode:</label>
                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={() => setIngestMode('preset')}
                    className={`p-2.5 rounded-lg text-xs font-medium border text-center transition cursor-pointer ${
                      ingestMode === 'preset'
                        ? 'bg-cyan-600/20 border-cyan-500/50 text-cyan-300'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-white'
                    }`}
                  >
                    Built-in Sample Preset
                  </button>
                  <button
                    type="button"
                    onClick={() => setIngestMode('upload')}
                    className={`p-2.5 rounded-lg text-xs font-medium border text-center transition cursor-pointer ${
                      ingestMode === 'upload'
                        ? 'bg-cyan-600/20 border-cyan-500/50 text-cyan-300'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-white'
                    }`}
                  >
                    Upload JSON / JSONL
                  </button>
                </div>
              </div>

              {ingestMode === 'preset' ? (
                <div>
                  <label className="block text-xs font-mono text-slate-300 mb-1">Select Preset:</label>
                  <div className="space-y-2">
                    {[
                      {
                        id: 'auth_bruteforce',
                        name: 'AUTH-001 Brute Force Sample',
                        desc: 'Single IP generating failed logins followed by a success against target user.',
                      },
                      {
                        id: 'password_spray',
                        name: 'AUTH-002 Password Spraying Sample',
                        desc: 'Single IP spraying authentication failures across 5+ unique usernames.',
                      },
                      {
                        id: 'distributed_auth',
                        name: 'AUTH-003 Distributed Auth Spike Sample',
                        desc: 'Multi-IP distributed credential stuffing spike within a tight time window.',
                      },
                      {
                        id: 'process_execution',
                        name: 'PROC-001 Suspicious Process Spawn Sample',
                        desc: 'Suspicious shell and script interpreter spawns with encoded cmdlines.',
                      },
                    ].map((p) => (
                      <label
                        key={p.id}
                        className={`p-3 rounded-lg border flex items-start gap-3 cursor-pointer transition ${
                          selectedPreset === p.id
                            ? 'bg-slate-800/80 border-cyan-500/50 text-white'
                            : 'bg-slate-950/50 border-slate-800 text-slate-400 hover:border-slate-700'
                        }`}
                      >
                        <input
                          type="radio"
                          name="preset"
                          value={p.id}
                          checked={selectedPreset === p.id}
                          onChange={(e) => setSelectedPreset(e.target.value)}
                          className="mt-1"
                        />
                        <div>
                          <p className="font-semibold text-xs text-slate-200">{p.name}</p>
                          <p className="text-[11px] text-slate-400 leading-normal">{p.desc}</p>
                        </div>
                      </label>
                    ))}
                  </div>
                </div>
              ) : (
                <div>
                  <label className="block text-xs font-mono text-slate-300 mb-1">
                    Select JSON or JSONL file (Max 5MB):
                  </label>
                  <input
                    type="file"
                    accept=".json,.jsonl"
                    onChange={(e) => {
                      if (e.target.files && e.target.files[0]) {
                        setSelectedFile(e.target.files[0]);
                      }
                    }}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-300 file:mr-3 file:py-1 file:px-2.5 file:rounded-md file:border-0 file:text-xs file:font-semibold file:bg-slate-800 file:text-slate-200 hover:file:bg-slate-700 cursor-pointer"
                  />
                  <p className="text-[11px] text-slate-400 mt-1">
                    Must adhere to normalized SecurityEvent schema or raw collector format.
                  </p>
                </div>
              )}

              <div className="flex items-center justify-end gap-3 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setIsIngestModalOpen(false)}
                  className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium transition cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isSubmittingIngest}
                  className="flex items-center gap-2 px-5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-bold shadow-lg shadow-cyan-950/40 transition disabled:opacity-50 cursor-pointer"
                >
                  {isSubmittingIngest ? (
                    <>
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                      <span>Ingesting & Evaluating...</span>
                    </>
                  ) : (
                    <>
                      <UploadCloud className="w-3.5 h-3.5" />
                      <span>Ingest & Run Detections</span>
                    </>
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL 2: Register New Source */}
      {isRegisterModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-in fade-in duration-150">
          <div className="w-full max-w-md rounded-2xl bg-slate-900 border border-slate-800 shadow-2xl p-6 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="font-bold text-white text-base flex items-center gap-2">
                <PlusCircle className="w-5 h-5 text-cyan-400" />
                Register Log Source
              </h3>
              <button
                onClick={() => setIsRegisterModalOpen(false)}
                className="text-slate-400 hover:text-white text-xl font-mono leading-none cursor-pointer"
              >
                &times;
              </button>
            </div>

            <form onSubmit={handleRegisterSource} className="space-y-3">
              <div>
                <label className="block text-xs font-mono text-slate-300 mb-1">Source ID (Slug):</label>
                <input
                  type="text"
                  placeholder="e.g. okta-sso-logs, crowdstrike-fdr"
                  value={newSourceId}
                  onChange={(e) => setNewSourceId(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
                  required
                />
              </div>

              <div>
                <label className="block text-xs font-mono text-slate-300 mb-1">Source Display Name:</label>
                <input
                  type="text"
                  placeholder="e.g. Okta Identity Provider Feed"
                  value={newSourceName}
                  onChange={(e) => setNewSourceName(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                  required
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-mono text-slate-300 mb-1">Source Type:</label>
                  <select
                    value={newSourceType}
                    onChange={(e) => setNewSourceType(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
                  >
                    <option value="auth_log">Authentication Log</option>
                    <option value="endpoint">Endpoint / Process</option>
                    <option value="firewall">Firewall / Network</option>
                    <option value="cloud_trail">Cloud Audit Trail</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-mono text-slate-300 mb-1">Format:</label>
                  <select
                    value={newSourceFormat}
                    onChange={(e) => setNewSourceFormat(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
                  >
                    <option value="json">JSON Array</option>
                    <option value="jsonl">JSON Lines (.jsonl)</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-xs font-mono text-slate-300 mb-1">Description:</label>
                <textarea
                  placeholder="Brief summary of what security telemetry this feed provides..."
                  value={newSourceDesc}
                  onChange={(e) => setNewSourceDesc(e.target.value)}
                  rows={2}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 resize-none"
                />
              </div>

              <div className="flex items-center justify-end gap-3 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setIsRegisterModalOpen(false)}
                  className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium transition cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isRegistering}
                  className="px-5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-bold transition disabled:opacity-50 cursor-pointer"
                >
                  {isRegistering ? 'Registering...' : 'Register Source'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
