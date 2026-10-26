import React, { useState } from 'react';
import { Header } from './Header';
import { Sidebar } from './Sidebar';
import type { NavRoute } from './Sidebar';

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
    overview: 'Security Operations Overview',
    alerts: 'SOC Alert Triage Queue',
    cases: 'Incident Cases & Timeline',
    detections: 'Detection Center & Spec Validation',
    sources: 'Telemetry Sources & Ingestion Health',
    playbooks: 'Safe Response Playbooks',
  };

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[#060911] text-slate-100">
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
      <div className="flex flex-1 flex-col overflow-hidden">
        <Header
          currentSection={routeTitles[currentRoute]}
          onRefresh={onRefresh}
          isRefreshing={isRefreshing}
        />
        <main className="flex-1 overflow-y-auto p-6 bg-[#070b14]">
          <div className="mx-auto max-w-7xl">
            {children}
          </div>
        </main>
      </div>
    </div>
  );
};
