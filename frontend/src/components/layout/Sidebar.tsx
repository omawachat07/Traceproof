import React from 'react';
import {
  LayoutDashboard,
  AlertTriangle,
  ShieldAlert,
  Cpu,
  Radio,
  BookOpen,
  ChevronLeft,
  ChevronRight,
  Shield,
} from 'lucide-react';

export type NavRoute = 'overview' | 'alerts' | 'cases' | 'detections' | 'sources' | 'playbooks';

interface SidebarProps {
  currentRoute: NavRoute;
  onRouteChange: (route: NavRoute) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  unassignedAlertsCount?: number;
  openCasesCount?: number;
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentRoute,
  onRouteChange,
  collapsed,
  onToggleCollapse,
  unassignedAlertsCount,
  openCasesCount,
}) => {
  const navItems = [
    {
      id: 'overview' as NavRoute,
      label: 'Overview',
      icon: LayoutDashboard,
    },
    {
      id: 'alerts' as NavRoute,
      label: 'Alert Queue',
      icon: AlertTriangle,
      badge: unassignedAlertsCount && unassignedAlertsCount > 0 ? unassignedAlertsCount : undefined,
      badgeColor: 'bg-red-500/20 text-red-300 border-red-500/40',
    },
    {
      id: 'cases' as NavRoute,
      label: 'Incident Cases',
      icon: ShieldAlert,
      badge: openCasesCount && openCasesCount > 0 ? openCasesCount : undefined,
      badgeColor: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
    },
    {
      id: 'detections' as NavRoute,
      label: 'Detection Center',
      icon: Cpu,
    },
    {
      id: 'sources' as NavRoute,
      label: 'Telemetry Sources',
      icon: Radio,
    },
    {
      id: 'playbooks' as NavRoute,
      label: 'Response Playbooks',
      icon: BookOpen,
    },
  ];

  return (
    <aside
      className={`relative z-40 flex flex-col border-r border-[#1c2944] bg-[#070b16] transition-all duration-300 ease-in-out ${
        collapsed ? 'w-16' : 'w-60'
      }`}
    >
      {/* Brand Header */}
      <div className="flex h-14 items-center gap-3 border-b border-[#1c2944] px-4">
        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-teal-500/10 border border-teal-500/30 text-teal-400">
          <Shield className="h-4 w-4" />
        </div>
        {!collapsed && (
          <div className="flex flex-col">
            <span className="text-xs font-bold tracking-wider text-slate-100 font-mono">TRACEPROOF</span>
            <span className="text-[10px] tracking-widest text-slate-400 uppercase font-mono">SOC PLATFORM</span>
          </div>
        )}
      </div>

      {/* Nav Items */}
      <nav className="flex-1 space-y-1 p-2">
        {navItems.map((item) => {
          const Icon = item.icon;
          const isActive = currentRoute === item.id;
          return (
            <button
              key={item.id}
              onClick={() => onRouteChange(item.id)}
              title={collapsed ? item.label : undefined}
              className={`group flex w-full items-center gap-3 rounded-md px-3 py-2 text-xs font-medium transition-colors cursor-pointer ${
                isActive
                  ? 'bg-teal-500/10 text-teal-300 border border-teal-500/30'
                  : 'text-slate-400 hover:bg-[#0f172a] hover:text-slate-200 border border-transparent'
              }`}
            >
              <Icon className={`h-4 w-4 shrink-0 ${isActive ? 'text-teal-400' : 'text-slate-400 group-hover:text-slate-300'}`} />
              {!collapsed && (
                <div className="flex flex-1 items-center justify-between">
                  <span className="tracking-wide">{item.label}</span>
                  {item.badge !== undefined && (
                    <span
                      className={`ml-auto px-1.5 py-0.2 rounded text-[10px] font-mono border ${item.badgeColor}`}
                    >
                      {item.badge}
                    </span>
                  )}
                </div>
              )}
            </button>
          );
        })}
      </nav>

      {/* Collapse Toggle Footer */}
      <div className="border-t border-[#1c2944] p-2">
        <button
          onClick={onToggleCollapse}
          className="flex w-full items-center justify-center rounded-md p-2 text-slate-400 hover:bg-[#0f172a] hover:text-slate-200 transition-colors cursor-pointer"
          title={collapsed ? 'Expand Sidebar' : 'Collapse Sidebar'}
        >
          {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
        </button>
      </div>
    </aside>
  );
};
