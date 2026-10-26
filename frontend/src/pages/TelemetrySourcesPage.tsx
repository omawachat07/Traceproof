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
  Radio,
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

  const totalAccepted = runs.reduce((acc, r) => acc + (r.accepted_count || 0), 0);
  const totalDuplicates = runs.reduce((acc, r) => acc + (r.duplicates_count || 0), 0);
  const totalMalformed = runs.reduce((acc, r) => acc + (r.malformed_count || 0), 0);

  return (
    <div className="space-y-6">
      {/* 1. TOP HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-5 rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm">
        <div>
          <div className="flex items-center gap-2 mb-1.5">
            <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-[#43D4F4]/10 text-[#43D4F4] border border-[#43D4F4]/20">
              LOG PIPELINE
            </span>
            <span className="text-[10px] font-mono text-[#71F0AB]">
              IDEMPOTENT SQLITE STORAGE
            </span>
          </div>
          <h1 className="text-xl font-bold font-mono tracking-tight text-[#F8FAFC]">
            Telemetry Sources & Ingestion Pipeline
          </h1>
          <p className="text-xs text-[#94A3B8] max-w-2xl mt-1 leading-relaxed">
            Register telemetry endpoints, ingest synthetic datasets, and run in-memory detection evaluation runs.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => setIsRegisterModalOpen(true)}
            className="flex items-center gap-1.5 px-3.5 py-2 rounded bg-[#080B10] hover:bg-[#151E2B] text-[#F8FAFC] font-mono text-xs border border-[#243140] transition cursor-pointer"
          >
            <PlusCircle className="w-3.5 h-3.5 text-[#43D4F4]" />
            <span>Register Source</span>
          </button>
          <button
            onClick={() => handleOpenIngest()}
            className="flex items-center gap-2 px-4 py-2 rounded bg-[#43D4F4] hover:bg-[#43E7E0] text-[#080B10] font-mono text-xs font-bold shadow-md transition cursor-pointer"
          >
            <UploadCloud className="w-3.5 h-3.5" />
            <span>Ingest Telemetry</span>
          </button>
        </div>
      </div>

      {/* Scope Disclaimer */}
      <div className="p-4 rounded-xl bg-[#101722]/85 backdrop-blur-sm border border-[#243140] flex items-start gap-3">
        <Database className="w-4 h-4 text-[#43D4F4] shrink-0 mt-0.5" />
        <div className="text-xs text-[#94A3B8] leading-relaxed space-y-1 font-sans">
          <p className="font-semibold text-[#E2E8F0]">Deterministic Ingestion & Idempotency Guarantees</p>
          <p>
            Ingested records are parsed, validated, and normalized to UTC timestamps. Duplicate event IDs are safely
            ignored via idempotent SQLite inserts. Ingestion immediately invokes detection rules and updates alert queues.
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
        <div className="p-5 rounded-xl bg-[#71F0AB]/10 border border-[#71F0AB]/30 text-[#71F0AB] space-y-3 shadow-lg">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-5 h-5 text-[#71F0AB]" />
              <h3 className="font-bold text-[#F8FAFC] text-sm font-mono">
                Ingestion Completed & Detections Evaluated
              </h3>
            </div>
            <span className="text-[10px] font-mono text-[#71F0AB] bg-[#71F0AB]/20 px-2 py-0.5 rounded">
              RUN: {ingestResult.run_id}
            </span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
            <div className="p-2.5 rounded bg-[#080B10] border border-[#71F0AB]/20">
              <span className="text-[#94A3B8] block text-[10px]">Accepted Events:</span>
              <span className="text-[#71F0AB] font-bold text-sm">+{ingestResult.accepted_count}</span>
            </div>
            <div className="p-2.5 rounded bg-[#080B10] border border-[#71F0AB]/20">
              <span className="text-[#94A3B8] block text-[10px]">Duplicates Filtered:</span>
              <span className="text-[#F8FAFC] font-bold text-sm">{ingestResult.duplicates_count}</span>
            </div>
            <div className="p-2.5 rounded bg-[#080B10] border border-[#71F0AB]/20">
              <span className="text-[#94A3B8] block text-[10px]">Malformed Records:</span>
              <span className="text-[#F8FAFC] font-bold text-sm">{ingestResult.malformed_count}</span>
            </div>
            <div className="p-2.5 rounded bg-[#080B10] border border-[#71F0AB]/20">
              <span className="text-[#94A3B8] block text-[10px]">Alerts Generated:</span>
              <span className="text-[#EF4444] font-bold text-sm">+{ingestResult.alerts_generated}</span>
            </div>
          </div>

          <div className="flex items-center justify-between text-xs pt-1">
            <p className="text-[#E2E8F0] font-sans">{ingestResult.message}</p>
            {ingestResult.alerts_generated > 0 && onViewAlerts && (
              <button
                onClick={onViewAlerts}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#43D4F4] hover:bg-[#43E7E0] text-[#080B10] font-mono font-bold text-xs transition cursor-pointer shadow-sm"
              >
                <span>View Generated Alerts</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>
      )}

      {/* Sources Grid */}
      <div className="space-y-4">
        <div className="flex items-center justify-between border-b border-[#243140] pb-2.5">
          <div>
            <h2 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase flex items-center gap-2">
              <Radio className="w-4 h-4 text-[#43D4F4]" />
              Monitored Telemetry Feeds
            </h2>
            <p className="text-[11px] text-[#64748B]">
              Registered log collectors with schema contracts and operational statuses
            </p>
          </div>
          <span className="text-xs font-mono text-[#64748B]">{sources.length} Feeds</span>
        </div>

        {isLoading ? (
          <div className="p-8 text-center text-[#94A3B8] text-xs font-mono animate-pulse">
            LOADING TELEMETRY SOURCES...
          </div>
        ) : sources.length === 0 ? (
          <div className="p-8 text-center rounded-xl bg-[#101722] border border-[#243140] text-[#94A3B8] text-xs font-mono">
            No telemetry sources registered yet. Click "Register Source" to add one.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {sources.map((s) => (
              <div
                key={s.source_id}
                className="p-5 rounded-xl bg-[#101722]/85 backdrop-blur-sm border border-[#243140] hover:border-[#324458] transition-all space-y-4 flex flex-col justify-between shadow-sm"
              >
                <div>
                  <div className="flex items-start justify-between gap-2 mb-2">
                    <div>
                      <span className="text-xs font-mono font-bold text-[#43D4F4] bg-[#43D4F4]/10 px-2 py-0.5 rounded border border-[#43D4F4]/20">
                        {s.source_id}
                      </span>
                      <h3 className="font-semibold text-[#F8FAFC] text-sm mt-1.5">{s.source_name}</h3>
                    </div>
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono bg-[#71F0AB]/10 text-[#71F0AB] border border-[#71F0AB]/20">
                      <span className="w-1.5 h-1.5 rounded-full bg-[#71F0AB] animate-pulse" />
                      {s.most_recent_status || 'active'}
                    </span>
                  </div>

                  <p className="text-xs text-[#94A3B8] leading-relaxed min-h-[36px]">
                    {s.description || 'Raw security event collector feed.'}
                  </p>

                  <div className="grid grid-cols-2 gap-2 text-xs font-mono mt-3">
                    <div className="p-2 rounded bg-[#080B10] border border-[#243140]">
                      <span className="text-[#64748B] text-[10px] block">TYPE</span>
                      <span className="text-[#E2E8F0]">{s.source_type}</span>
                    </div>
                    <div className="p-2 rounded bg-[#080B10] border border-[#243140]">
                      <span className="text-[#64748B] text-[10px] block">FORMAT</span>
                      <span className="text-[#E2E8F0] uppercase">{s.format}</span>
                    </div>
                  </div>
                </div>

                <div className="pt-3 border-t border-[#243140] flex items-center justify-between">
                  <span className="text-[10px] text-[#64748B] font-mono">
                    Registered: {new Date(s.registered_at).toLocaleDateString()}
                  </span>
                  <button
                    onClick={() => handleOpenIngest(s.source_id)}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#151E2B] hover:bg-[#1C283A] text-[#43D4F4] font-mono text-xs border border-[#243140] transition cursor-pointer"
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

      {/* Ingestion Runs History Table */}
      <div className="space-y-4 pt-4">
        <div className="flex items-center justify-between border-b border-[#243140] pb-2.5">
          <div>
            <h2 className="text-xs font-mono font-bold tracking-wider text-[#F8FAFC] uppercase flex items-center gap-2">
              <Clock className="w-4 h-4 text-[#64748B]" />
              Ingestion Execution Telemetry
            </h2>
            <p className="text-[11px] text-[#64748B]">
              Deterministic log parsing run history, event counts, and deduplication audit records
            </p>
          </div>
          <span className="text-xs font-mono text-[#64748B]">{runs.length} Recorded Runs</span>
        </div>

        {runs.length === 0 ? (
          <div className="p-8 text-center rounded-xl bg-[#101722] border border-[#243140] text-[#64748B] text-xs font-mono">
            No ingestion runs recorded yet. Use the "Ingest Telemetry" button above to ingest sample datasets.
          </div>
        ) : (
          <div className="overflow-x-auto rounded-xl border border-[#243140] bg-[#101722]/85 backdrop-blur-sm shadow-lg">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-[#243140] bg-[#080B10] text-[#64748B] text-[10px] uppercase tracking-wider">
                  <th className="p-3">RUN ID</th>
                  <th className="p-3">SOURCE ID</th>
                  <th className="p-3">FILE / PRESET</th>
                  <th className="p-3 text-center text-[#71F0AB]">ACCEPTED</th>
                  <th className="p-3 text-center text-[#94A3B8]">DUPLICATES</th>
                  <th className="p-3 text-center text-[#EF4444]">MALFORMED</th>
                  <th className="p-3">STATUS</th>
                  <th className="p-3 text-right">TIMESTAMP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#243140]/60">
                {runs.map((r) => (
                  <tr key={r.run_id} className="hover:bg-[#151E2B] transition">
                    <td className="p-3 text-[#E2E8F0] font-semibold">{r.run_id}</td>
                    <td className="p-3 text-[#43D4F4]">{r.source_id || 'n/a'}</td>
                    <td className="p-3 text-[#94A3B8] max-w-xs truncate" title={r.file_path}>
                      {r.file_path}
                    </td>
                    <td className="p-3 text-center text-[#71F0AB] font-bold">+{r.accepted_count}</td>
                    <td className="p-3 text-center text-[#94A3B8]">{r.duplicates_count}</td>
                    <td className="p-3 text-center">
                      <span className={r.malformed_count > 0 ? 'text-[#EF4444] font-bold' : 'text-[#64748B]'}>
                        {r.malformed_count}
                      </span>
                    </td>
                    <td className="p-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                          r.status === 'success' || r.status === 'completed'
                            ? 'bg-[#71F0AB]/10 text-[#71F0AB] border border-[#71F0AB]/20'
                            : 'bg-[#EF4444]/10 text-[#EF4444] border border-[#EF4444]/20'
                        }`}
                      >
                        {r.status}
                      </span>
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

      {/* MODAL 1: Ingest Telemetry */}
      {isIngestModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm">
          <div className="w-full max-w-lg rounded-xl bg-[#101722] border border-[#243140] shadow-2xl p-6 space-y-5 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-[#243140] pb-3">
              <div>
                <h3 className="font-bold text-[#F8FAFC] text-sm flex items-center gap-2">
                  <UploadCloud className="w-4 h-4 text-[#43D4F4]" />
                  Ingest Security Telemetry
                </h3>
                <p className="text-[11px] text-[#64748B]">
                  Feed synthetic log telemetry into the deterministic detection pipeline
                </p>
              </div>
              <button
                onClick={() => setIsIngestModalOpen(false)}
                className="text-[#64748B] hover:text-[#F8FAFC] text-lg font-mono leading-none cursor-pointer"
              >
                &times;
              </button>
            </div>

            <form onSubmit={handleExecuteIngest} className="space-y-4">
              <div>
                <label className="block text-[11px] text-[#94A3B8] mb-1">Target Log Feed:</label>
                <select
                  value={targetSourceId}
                  onChange={(e) => setTargetSourceId(e.target.value)}
                  className="w-full bg-[#080B10] border border-[#243140] rounded p-2 text-xs text-[#F8FAFC] font-mono focus:outline-none focus:border-[#43D4F4]"
                >
                  {sources.map((s) => (
                    <option key={s.source_id} value={s.source_id}>
                      {s.source_id} &mdash; {s.source_name} ({s.format})
                    </option>
                  ))}
                </select>
              </div>

              {/* Mode Toggle */}
              <div>
                <label className="block text-[11px] text-[#94A3B8] mb-1">Ingestion Mode:</label>
                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={() => setIngestMode('preset')}
                    className={`p-2 rounded text-xs font-medium border text-center transition cursor-pointer ${
                      ingestMode === 'preset'
                        ? 'bg-[#43D4F4]/10 border-[#43D4F4]/40 text-[#43D4F4] font-bold'
                        : 'bg-[#080B10] border-[#243140] text-[#94A3B8] hover:text-[#F8FAFC]'
                    }`}
                  >
                    Built-in Sample Preset
                  </button>
                  <button
                    type="button"
                    onClick={() => setIngestMode('upload')}
                    className={`p-2 rounded text-xs font-medium border text-center transition cursor-pointer ${
                      ingestMode === 'upload'
                        ? 'bg-[#43D4F4]/10 border-[#43D4F4]/40 text-[#43D4F4] font-bold'
                        : 'bg-[#080B10] border-[#243140] text-[#94A3B8] hover:text-[#F8FAFC]'
                    }`}
                  >
                    Upload JSON / JSONL
                  </button>
                </div>
              </div>

              {ingestMode === 'preset' ? (
                <div>
                  <label className="block text-[11px] text-[#94A3B8] mb-1">Select Preset:</label>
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
                        className={`p-2.5 rounded border flex items-start gap-2.5 cursor-pointer transition ${
                          selectedPreset === p.id
                            ? 'bg-[#151E2B] border-[#43D4F4]/50 text-[#F8FAFC]'
                            : 'bg-[#080B10] border-[#243140] text-[#94A3B8] hover:border-[#324458]'
                        }`}
                      >
                        <input
                          type="radio"
                          name="preset"
                          value={p.id}
                          checked={selectedPreset === p.id}
                          onChange={(e) => setSelectedPreset(e.target.value)}
                          className="mt-0.5"
                        />
                        <div>
                          <p className="font-semibold text-xs text-[#E2E8F0]">{p.name}</p>
                          <p className="text-[11px] text-[#64748B] leading-normal font-sans">{p.desc}</p>
                        </div>
                      </label>
                    ))}
                  </div>
                </div>
              ) : (
                <div>
                  <label className="block text-[11px] text-[#94A3B8] mb-1">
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
                    className="w-full bg-[#080B10] border border-[#243140] rounded p-2 text-xs text-[#94A3B8] file:mr-3 file:py-1 file:px-2.5 file:rounded file:border-0 file:text-xs file:font-semibold file:bg-[#151E2B] file:text-[#E2E8F0] hover:file:bg-[#1C283A] cursor-pointer"
                  />
                  <p className="text-[10px] text-[#64748B] mt-1 font-sans">
                    Must adhere to normalized SecurityEvent schema or raw collector format.
                  </p>
                </div>
              )}

              <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#243140]">
                <button
                  type="button"
                  onClick={() => setIsIngestModalOpen(false)}
                  className="px-4 py-2 rounded border border-[#243140] bg-[#080B10] text-[#94A3B8] hover:text-[#F8FAFC] transition cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isSubmittingIngest}
                  className="flex items-center gap-1.5 px-4 py-2 rounded bg-[#43D4F4] hover:bg-[#43E7E0] text-[#080B10] text-xs font-bold transition disabled:opacity-50 cursor-pointer shadow-sm"
                >
                  {isSubmittingIngest ? (
                    <>
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                      <span>Ingesting &amp; Evaluating...</span>
                    </>
                  ) : (
                    <>
                      <UploadCloud className="w-3.5 h-3.5" />
                      <span>Ingest &amp; Run Detections</span>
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
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-xl bg-[#101722] border border-[#243140] shadow-2xl p-6 space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-[#243140] pb-3">
              <h3 className="font-bold text-[#F8FAFC] text-sm flex items-center gap-2">
                <PlusCircle className="w-4 h-4 text-[#43D4F4]" />
                Register Log Source Feed
              </h3>
              <button
                onClick={() => setIsRegisterModalOpen(false)}
                className="text-[#64748B] hover:text-[#F8FAFC] text-lg font-mono leading-none cursor-pointer"
              >
                &times;
              </button>
            </div>

            <form onSubmit={handleRegisterSource} className="space-y-3">
              <div>
                <label className="block text-[11px] text-[#94A3B8] mb-1">Source ID (Slug):</label>
                <input
                  type="text"
                  placeholder="e.g. okta-sso-logs, crowdstrike-fdr"
                  value={newSourceId}
                  onChange={(e) => setNewSourceId(e.target.value)}
                  className="w-full bg-[#080B10] border border-[#243140] rounded p-2 text-xs text-[#F8FAFC] font-mono focus:outline-none focus:border-[#43D4F4]"
                  required
                />
              </div>

              <div>
                <label className="block text-[11px] text-[#94A3B8] mb-1">Display Name:</label>
                <input
                  type="text"
                  placeholder="e.g. Okta Identity Provider Feed"
                  value={newSourceName}
                  onChange={(e) => setNewSourceName(e.target.value)}
                  className="w-full bg-[#080B10] border border-[#243140] rounded p-2 text-xs text-[#F8FAFC] focus:outline-none focus:border-[#43D4F4]"
                  required
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-[#94A3B8] mb-1">Source Type:</label>
                  <select
                    value={newSourceType}
                    onChange={(e) => setNewSourceType(e.target.value)}
                    className="w-full bg-[#080B10] border border-[#243140] rounded p-2 text-xs text-[#F8FAFC] font-mono focus:outline-none focus:border-[#43D4F4] cursor-pointer"
                  >
                    <option value="auth_log">Authentication Log</option>
                    <option value="endpoint">Endpoint / Process</option>
                    <option value="firewall">Firewall / Network</option>
                    <option value="cloud_trail">Cloud Audit Trail</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-[#94A3B8] mb-1">Format:</label>
                  <select
                    value={newSourceFormat}
                    onChange={(e) => setNewSourceFormat(e.target.value)}
                    className="w-full bg-[#080B10] border border-[#243140] rounded p-2 text-xs text-[#F8FAFC] font-mono focus:outline-none focus:border-[#43D4F4] cursor-pointer"
                  >
                    <option value="json">JSON Array</option>
                    <option value="jsonl">JSON Lines (.jsonl)</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-[11px] text-[#94A3B8] mb-1">Description:</label>
                <textarea
                  placeholder="Security telemetry description..."
                  value={newSourceDesc}
                  onChange={(e) => setNewSourceDesc(e.target.value)}
                  rows={2}
                  className="w-full bg-[#080B10] border border-[#243140] rounded p-2 text-xs text-[#F8FAFC] focus:outline-none focus:border-[#43D4F4] resize-none"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#243140]">
                <button
                  type="button"
                  onClick={() => setIsRegisterModalOpen(false)}
                  className="px-4 py-2 rounded border border-[#243140] bg-[#080B10] text-[#94A3B8] hover:text-[#F8FAFC] transition cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isRegistering}
                  className="px-4 py-2 rounded bg-[#43D4F4] hover:bg-[#43E7E0] text-[#080B10] text-xs font-bold transition disabled:opacity-50 cursor-pointer"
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
