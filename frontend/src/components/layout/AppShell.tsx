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
  children: React.ReactNode;
}

export const AppShell: React.FC<AppShellProps> = ({
  currentRoute,
  onRouteChange,
  onRefresh,
  isRefreshing,
  unassignedAlertsCount,
  openCasesCount,
  children,
}) => {
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(false);

  const routeTitles: Record<NavRoute, string> = {
    overview: 'Security Overview',
    alerts: 'Alert Queue',
    cases: 'Incident Cases',
    detections: 'Detection Center',
    sources: 'Telemetry Sources',
    playbooks: 'Response Playbooks',
    login: 'Account Sign In',
    register: 'Create Account',
    profile: 'Operator Profile',
    settings: 'System Settings',
  };

  return (
    <div className="relative flex h-screen w-screen overflow-hidden bg-[#080B10] text-[#F8FAFC]">
      {/* 
        PERSISTENT GLOBAL GPU FLUID SIMULATION
        Mounted once at the application shell level.
        Persists across route transitions without context reset.
        Automatically enabled; respects prefers-reduced-motion internally.
        Pointer events are non-blocking (pointer-events: none).
      */}
      <FluidSimulation
        className="fixed inset-0 w-screen h-screen z-[1] pointer-events-none"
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
          onRouteChange={onRouteChange}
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
