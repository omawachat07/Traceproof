import React, { useState } from 'react';
import { Header } from './Header';
import { Sidebar } from './Sidebar';
import type { NavRoute } from './Sidebar';
import { FluidSimulation } from '../visualization/FluidSimulation';

interface AppShellProps {
  currentRoute: NavRoute;
  onRouteChange: (route: NavRoute) => void;
  onRefresh: () => void;
  isRefreshing?: boolean;
  unassignedAlertsCount?: number;
  openCasesCount?: number;
  fluidEnabled?: boolean;
  onToggleFluid?: () => void;
  children: React.ReactNode;
}

export const AppShell: React.FC<AppShellProps> = ({
  currentRoute,
  onRouteChange,
  onRefresh,
  isRefreshing,
  unassignedAlertsCount,
  openCasesCount,
  fluidEnabled = true,
  onToggleFluid,
  children,
}) => {
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(false);

  const routeTitles: Record<NavRoute, string> = {
    overview: 'Security Operations Overview',
    alerts: 'SOC Alert Triage Queue',
    cases: 'Incident Cases & Timeline',
    detections: 'Detection Center & Spec Validation',
    sources: 'Telemetry Sources & Ingestion Health',
    playbooks: 'Safe Response Playbooks',
  };

  return (
    <div className="relative flex h-screen w-screen overflow-hidden bg-[#080B10] text-[#F8FAFC]">
      {/* 
        PERSISTENT GLOBAL GPU FLUID SIMULATION
        Mounted once at the application shell level.
        Persists across route transitions without context reset.
        Pointer events are non-blocking (pointer-events: none).
      */}
      <FluidSimulation
        className="fixed inset-0 w-screen h-screen z-[1] pointer-events-none"
        enabled={fluidEnabled}
      />

      {/* Sidebar Navigation */}
      <Sidebar
        currentRoute={currentRoute}
        onRouteChange={onRouteChange}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed(!sidebarCollapsed)}
        unassignedAlertsCount={unassignedAlertsCount}
        openCasesCount={openCasesCount}
      />

      {/* Main Content Viewport */}
      <div className="flex flex-1 flex-col overflow-hidden min-w-0 relative z-10">
        <Header
          currentSection={routeTitles[currentRoute]}
          onRefresh={onRefresh}
          isRefreshing={isRefreshing}
          fluidEnabled={fluidEnabled}
          onToggleFluid={onToggleFluid}
        />
        <main className="flex-1 overflow-y-auto p-4 sm:p-6 bg-[#080B10]/40 cyber-grid-bg relative z-10">
          <div className="mx-auto max-w-7xl relative z-10">
            {children}
          </div>
        </main>
      </div>
    </div>
  );
};
