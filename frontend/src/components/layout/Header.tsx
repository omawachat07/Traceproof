import React, { useEffect, useState } from 'react';
import { api } from '../../api/client';
import type { HealthResponse } from '../../api/types';
import { RefreshCw, Database } from 'lucide-react';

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
    setLastRefreshed(new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }));
    checkHealth();
  };

  return (
    <header className="sticky top-0 z-30 flex h-14 w-full items-center justify-between border-b border-[#1c2944] bg-[#090e1a]/95 px-6 backdrop-blur-md">
      <div className="flex items-center gap-3">
        <h1 className="text-sm font-semibold tracking-wide text-slate-100 uppercase">{currentSection}</h1>
      </div>

      <div className="flex items-center gap-4">
        {/* Backend Connectivity Status */}
        <div className="hidden sm:flex items-center gap-2 px-2.5 py-1 rounded border border-[#1e2c48] bg-[#0e1628] text-xs">
          {isOnline ? (
            <>
              <span className="flex h-2 w-2 rounded-full bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.5)]" />
              <span className="font-mono text-emerald-400">API CONNECTED</span>
            </>
          ) : (
            <>
              <span className="flex h-2 w-2 rounded-full bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.5)]" />
              <span className="font-mono text-red-400">API OFFLINE</span>
            </>
          )}
        </div>

        {/* Database target indicator */}
        {health && (
          <div className="hidden md:flex items-center gap-1.5 px-2.5 py-1 rounded border border-[#1e2c48] bg-[#0e1628] text-xs text-slate-400 font-mono">
            <Database className="w-3.5 h-3.5 text-slate-400" />
            <span className="truncate max-w-[150px]">{health.database_target}</span>
          </div>
        )}

        {/* Refresh button */}
        <button
          onClick={handleManualRefresh}
          disabled={isRefreshing}
          title={`Last refreshed at ${lastRefreshed}`}
          className="flex items-center gap-1.5 px-2.5 py-1 text-xs font-mono text-slate-300 rounded border border-[#1e2c48] bg-[#0e1628] hover:bg-[#141f38] hover:border-[#2d3e64] transition-all cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin text-teal-400' : ''}`} />
          <span className="hidden sm:inline">SYNC</span>
        </button>
      </div>
    </header>
  );
};
