import React from 'react';
import {
  LayoutDashboard,
  AlertTriangle,
  FolderOpen,
  Cpu,
  Radio,
  BookOpen,
  ChevronLeft,
  ChevronRight,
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
      label: 'Security Overview',
      code: 'SYS.01',
      icon: LayoutDashboard,
    },
    {
      id: 'alerts' as NavRoute,
      label: 'Alert Queue',
      code: 'SEC.02',
      icon: AlertTriangle,
      badge: unassignedAlertsCount && unassignedAlertsCount > 0 ? unassignedAlertsCount : undefined,
      badgeColor: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
    },
    {
      id: 'cases' as NavRoute,
      label: 'Incident Cases',
      code: 'CAS.03',
      icon: FolderOpen,
      badge: openCasesCount && openCasesCount > 0 ? openCasesCount : undefined,
      badgeColor: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
    },
    {
      id: 'detections' as NavRoute,
      label: 'Detection Center',
      code: 'DET.04',
      icon: Cpu,
    },
    {
      id: 'sources' as NavRoute,
      label: 'Telemetry Sources',
      code: 'TEL.05',
      icon: Radio,
    },
    {
      id: 'playbooks' as NavRoute,
      label: 'Response Playbooks',
      code: 'SOP.06',
      icon: BookOpen,
    },
  ];

  return (
    <aside
      className={`relative z-40 flex flex-col border-r border-[#243140] bg-[#080B10]/90 backdrop-blur-md transition-all duration-200 select-none ${
        collapsed ? 'w-16' : 'w-64'
      }`}
    >
      {/* Precision Brand Header */}
      <div className="flex h-16 items-center gap-3 border-b border-[#243140] px-4 bg-[#080B10]/90 backdrop-blur-md">
        {/* Geometric Shield / Node Crest Symbol */}
        <div className="relative flex h-9 w-9 shrink-0 items-center justify-center rounded bg-[#101722] border border-[#243140] group">
          <svg
            className="w-5 h-5 text-[#43D4F4]"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            {/* Hexagonal Shield */}
            <path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z" />
            {/* Digital Data Path Node */}
            <path d="M12 9v6" stroke="#71F0AB" strokeWidth="2.5" />
            <circle cx="12" cy="15" r="1.5" fill="#43D4F4" />
          </svg>
          <div className="absolute -top-0.5 -right-0.5 w-1.5 h-1.5 rounded-full bg-[#71F0AB]" />
        </div>

        {!collapsed && (
          <div className="flex flex-col min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="text-sm font-bold tracking-widest text-[#F8FAFC] font-mono">
                TRACEPROOF
              </span>
            </div>
            <span className="text-[10px] tracking-wider text-[#94A3B8] font-mono uppercase">
              CYBER DATA FLOW // OPS
            </span>
          </div>
        )}
      </div>

      {/* Navigation Group */}
      <div className="p-3">
        {!collapsed && (
          <div className="px-2 py-1.5 text-[10px] font-mono uppercase tracking-widest text-[#64748B]">
            OPERATIONS CONSOLE
          </div>
        )}
        <nav className="space-y-1 mt-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = currentRoute === item.id;
            return (
              <button
                key={item.id}
                onClick={() => onRouteChange(item.id)}
                title={collapsed ? `${item.label} (${item.code})` : undefined}
                className={`group relative flex w-full items-center gap-3 rounded px-3 py-2.5 text-xs font-medium transition-all duration-150 cursor-pointer ${
                  isActive
                    ? 'bg-[#101722] text-[#F8FAFC] border border-[#243140] shadow-sm'
                    : 'text-[#94A3B8] hover:bg-[#101722]/60 hover:text-[#E2E8F0] border border-transparent'
                }`}
              >
                {/* Active Left Indicator Pip */}
                {isActive && (
                  <span className="absolute left-0 top-1/2 -translate-y-1/2 w-1 h-4 rounded-r bg-[#43D4F4]" />
                )}

                <Icon
                  className={`h-4 w-4 shrink-0 transition-colors ${
                    isActive ? 'text-[#43D4F4]' : 'text-[#64748B] group-hover:text-[#94A3B8]'
                  }`}
                />

                {!collapsed && (
                  <div className="flex flex-1 items-center justify-between min-w-0">
                    <span className="truncate tracking-wide">{item.label}</span>
                    <div className="flex items-center gap-1.5 ml-auto">
                      {item.badge !== undefined ? (
                        <span
                          className={`px-1.5 py-0.2 rounded text-[10px] font-mono border ${item.badgeColor}`}
                        >
                          {item.badge}
                        </span>
                      ) : (
                        <span className="text-[9px] font-mono text-[#64748B] opacity-0 group-hover:opacity-100 transition-opacity">
                          {item.code}
                        </span>
                      )}
                    </div>
                  </div>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      {/* Forensic Engine Status Strip */}
      <div className="mt-auto border-t border-[#243140] p-3 bg-[#080B10]">
        {!collapsed && (
          <div className="p-2.5 rounded bg-[#101722] border border-[#243140] mb-2 space-y-1">
            <div className="flex items-center justify-between text-[10px] font-mono">
              <span className="text-[#64748B]">ENGINE:</span>
              <span className="text-[#71F0AB] font-semibold">DETECTION V1.0</span>
            </div>
            <div className="flex items-center justify-between text-[10px] font-mono">
              <span className="text-[#64748B]">CORPUS:</span>
              <span className="text-[#43D4F4]">32 SCENARIOS</span>
            </div>
          </div>
        )}

        <button
          onClick={onToggleCollapse}
          className="flex w-full items-center justify-center rounded p-1.5 text-[#64748B] hover:bg-[#101722] hover:text-[#E2E8F0] border border-transparent hover:border-[#243140] transition-colors cursor-pointer"
          title={collapsed ? 'Expand Operations Rail' : 'Collapse Operations Rail'}
        >
          {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
        </button>
      </div>
    </aside>
  );
};
