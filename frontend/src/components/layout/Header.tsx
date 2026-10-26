import React, { useEffect, useState } from 'react';
import { api } from '../../api/client';
import type { HealthResponse } from '../../api/types';
import { RefreshCw, Database, Terminal, Waves } from 'lucide-react';

interface HeaderProps {
  currentSection: string;
  onRefresh: () => void;
  isRefreshing?: boolean;
  fluidEnabled?: boolean;
  onToggleFluid?: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  currentSection,
  onRefresh,
  isRefreshing = false,
  fluidEnabled = true,
  onToggleFluid,
}) => {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [isOnline, setIsOnline] = useState<boolean>(true);
  const [lastRefreshed, setLastRefreshed] = useState<string>(
    new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  );

  const checkHealth = async () => {
    try {
      const data = await api.getHealth();
      setHealth(data);
      setIsOnline(true);
    } catch {
      setIsOnline(false);
    }
  };

  useEffect(() => {
    checkHealth();
    const interval = setInterval(checkHealth, 30000);
    return () => clearInterval(interval);
  }, []);

  const handleManualRefresh = () => {
    onRefresh();
    setLastRefreshed(
      new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
    );
    checkHealth();
  };

  return (
    <header className="sticky top-0 z-30 flex h-16 w-full items-center justify-between border-b border-[#243140] bg-[#080B10]/85 px-6 backdrop-blur-md select-none">
      {/* Active Section & Forensic Path */}
      <div className="flex items-center gap-3">
        <div className="hidden sm:flex items-center gap-2 text-xs font-mono text-[#64748B]">
          <Terminal className="w-3.5 h-3.5 text-[#43D4F4]" />
          <span>TRACEPROOF</span>
          <span className="text-[#243140]">/</span>
        </div>
        <h1 className="text-xs sm:text-sm font-semibold tracking-wider text-[#F8FAFC] uppercase font-mono">
          {currentSection}
        </h1>
      </div>

      {/* Operations Telemetry Bar */}
      <div className="flex items-center gap-3">
        {/* Environment / API Connectivity */}
        <div className="flex items-center gap-2 px-2.5 py-1 rounded bg-[#101722]/85 border border-[#243140] text-xs font-mono backdrop-blur-sm">
          {isOnline ? (
            <>
              <span className="relative flex h-2 w-2">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#71F0AB] opacity-75" />
                <span className="relative inline-flex rounded-full h-2 w-2 bg-[#71F0AB]" />
              </span>
              <span className="text-[#71F0AB] font-semibold text-[11px]">API ONLINE</span>
            </>
          ) : (
            <>
              <span className="h-2 w-2 rounded-full bg-[#EF4444]" />
              <span className="text-[#EF4444] font-semibold text-[11px]">OFFLINE</span>
            </>
          )}
        </div>

        {/* Database Target */}
        {health && (
          <div className="hidden lg:flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#101722]/85 border border-[#243140] text-[11px] text-[#94A3B8] font-mono backdrop-blur-sm">
            <Database className="w-3.5 h-3.5 text-[#43D4F4]" />
            <span className="text-[#64748B]">DB:</span>
            <span className="text-[#E2E8F0]">{health.database_target}</span>
          </div>
        )}

        {/* Global GPU Fluid Control */}
        {onToggleFluid && (
          <button
            onClick={onToggleFluid}
            title={fluidEnabled ? 'Pause GPU fluid advection' : 'Resume GPU fluid advection'}
            className={`flex items-center gap-1.5 px-2.5 py-1 text-xs font-mono rounded border transition-all cursor-pointer backdrop-blur-sm ${
              fluidEnabled
                ? 'bg-[#101722]/85 border-[#43D4F4]/40 text-[#43D4F4] hover:bg-[#151E2B]'
                : 'bg-[#101722]/85 border-[#243140] text-[#64748B] hover:text-[#94A3B8]'
            }`}
          >
            <Waves className={`w-3.5 h-3.5 ${fluidEnabled ? 'text-[#43D4F4]' : 'text-[#64748B]'}`} />
            <span className="text-[11px] font-semibold hidden md:inline">
              {fluidEnabled ? 'FLUID: ON' : 'FLUID: OFF'}
            </span>
          </button>
        )}

        {/* Sync Trigger */}
        <button
          onClick={handleManualRefresh}
          disabled={isRefreshing}
          title={`Last synchronized: ${lastRefreshed}`}
          className="flex items-center gap-1.5 px-3 py-1 text-xs font-mono text-[#E2E8F0] rounded bg-[#101722]/85 border border-[#243140] hover:border-[#324458] hover:bg-[#151E2B] transition-all cursor-pointer disabled:opacity-50 backdrop-blur-sm"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin text-[#43D4F4]' : 'text-[#64748B]'}`} />
          <span className="text-[11px] font-semibold">SYNC</span>
          <span className="hidden sm:inline text-[10px] text-[#64748B] ml-1">({lastRefreshed})</span>
        </button>
      </div>
    </header>
  );
};
