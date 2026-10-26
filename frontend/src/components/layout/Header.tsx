import React, { useEffect, useState } from 'react';
import { api } from '../../api/client';
import { RefreshCw, Terminal, Shield } from 'lucide-react';

interface HeaderProps {
  currentSection: string;
  onRefresh: () => void;
  isRefreshing?: boolean;
}

export const Header: React.FC<HeaderProps> = ({
  currentSection,
  onRefresh,
  isRefreshing = false,
}) => {
  // Starts as null to avoid displaying fake online status prior to initial ping
  const [isOnline, setIsOnline] = useState<boolean | null>(null);
  const [lastRefreshed, setLastRefreshed] = useState<string>(
    new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  );

  const checkHealth = async () => {
    try {
      await api.getHealth();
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
        {/* Real API Connection Status Indicator */}
        <div className="flex items-center gap-2 px-2.5 py-1 rounded bg-[#101722]/85 border border-[#243140] text-xs font-mono backdrop-blur-sm">
          {isOnline === true ? (
            <>
              <span className="relative flex h-2 w-2">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#71F0AB] opacity-75" />
                <span className="relative inline-flex rounded-full h-2 w-2 bg-[#71F0AB]" />
              </span>
              <span className="text-[#71F0AB] font-semibold text-[11px]">API ONLINE</span>
            </>
          ) : isOnline === false ? (
            <>
              <span className="h-2 w-2 rounded-full bg-[#EF4444]" />
              <span className="text-[#EF4444] font-semibold text-[11px]">API OFFLINE</span>
            </>
          ) : (
            <>
              <span className="h-2 w-2 rounded-full bg-[#64748B] animate-pulse" />
              <span className="text-[#64748B] text-[11px]">CONNECTING...</span>
            </>
          )}
        </div>

        {/* Public Demo Least-Privilege Badge */}
        <div className="hidden sm:flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#101722]/85 border border-[#243140] text-[11px] font-mono text-[#94A3B8] backdrop-blur-sm">
          <Shield className="w-3.5 h-3.5 text-[#43D4F4]" />
          <span>PUBLIC DEMO</span>
          <span className="text-[#64748B] text-[10px]">(READ-ONLY)</span>
        </div>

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
