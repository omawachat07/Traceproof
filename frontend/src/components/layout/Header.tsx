import React, { useEffect, useState, useRef } from 'react';
import { createPortal } from 'react-dom';
import { api } from '../../api/client';
import { useAuth } from '../../context/AuthContext';
import type { NavRoute } from './Sidebar';
import type {
  CollectorStatusResponse,
  CollectorActivityResponse,
  CollectorChannelStatus,
  ChannelPermissionInfo,
  PermissionApplyResponse,
} from '../../api/types';
import {
  RefreshCw,
  Terminal,
  Shield,
  User,
  LogIn,
  UserPlus,
  Settings,
  LogOut,
  ChevronDown,
  Activity,
  CheckCircle2,
  AlertTriangle,
  Info,
  X,
  Key,
  Lock,
  Eye,
  EyeOff,
  ShieldCheck,
} from 'lucide-react';

interface HeaderProps {
  currentSection: string;
  onRefresh: () => void;
  isRefreshing?: boolean;
  onRouteChange?: (route: NavRoute) => void;
}

export const Header: React.FC<HeaderProps> = ({
  currentSection,
  onRefresh,
  isRefreshing = false,
  onRouteChange,
}) => {
  const { user, isAuthenticated, role, registrationEnabled, logout } = useAuth();
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  // Local Operating System Collector State
  const [collectorStatus, setCollectorStatus] = useState<CollectorStatusResponse | null>(null);
  const [collectorActivity, setCollectorActivity] = useState<CollectorActivityResponse | null>(null);
  const [showCollectorModal, setShowCollectorModal] = useState<boolean>(false);
  const [isPollingCollector, setIsPollingCollector] = useState<boolean>(false);

  // Optional Windows Event Log Permission Setup State
  const [selectedChannelForRemediation, setSelectedChannelForRemediation] = useState<string | null>(null);
  const [permissionInfo, setPermissionInfo] = useState<ChannelPermissionInfo | null>(null);
  const [permissionToken, setPermissionToken] = useState<string | null>(null);
  const [showInstructionsForChannel, setShowInstructionsForChannel] = useState<string | null>(null);
  const [dismissedRemediationChannels, setDismissedRemediationChannels] = useState<Set<string>>(new Set());
  const [isRequestingElevation, setIsRequestingElevation] = useState<boolean>(false);
  const [remediationResult, setRemediationResult] = useState<PermissionApplyResponse | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // In-App Administrator Authentication & Elevation Step State
  const [remediationStep, setRemediationStep] = useState<'idle' | 'auth' | 'confirm'>('idle');
  const [adminUsernameInput, setAdminUsernameInput] = useState<string>('');
  const [adminPasswordInput, setAdminPasswordInput] = useState<string>('');
  const [showAdminPassword, setShowAdminPassword] = useState<boolean>(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [isAuthenticating, setIsAuthenticating] = useState<boolean>(false);
  const [authorizedAdmin, setAuthorizedAdmin] = useState<string | null>(null);

  // Allow opening collector modal via URL parameter or hash
  useEffect(() => {
    if (typeof window !== 'undefined' && (window.location.hash === '#collector' || window.location.search.includes('collector=open'))) {
      setShowCollectorModal(true);
    }
  }, []);

  // Prevent background body scrolling when the collector modal is open
  useEffect(() => {
    if (showCollectorModal) {
      const originalOverflow = document.body.style.overflow;
      document.body.style.overflow = 'hidden';
      return () => {
        document.body.style.overflow = originalOverflow;
      };
    }
  }, [showCollectorModal]);

  // Close collector modal on Escape key press (unless elevation request is active)
  useEffect(() => {
    if (!showCollectorModal) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !isRequestingElevation) {
        setShowCollectorModal(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [showCollectorModal, isRequestingElevation]);

  // Internal health monitoring state (not exposed in the public header)
  const [, setIsOnline] = useState<boolean | null>(null);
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

  const fetchCollectorStatus = async () => {
    try {
      const status = await api.getCollectorStatus();
      setCollectorStatus(status);
    } catch {
      // ignore when offline
    }
  };

  const fetchCollectorActivity = async () => {
    try {
      const act = await api.getCollectorActivity();
      setCollectorActivity(act);
    } catch {
      // ignore when offline
    }
  };

  useEffect(() => {
    checkHealth();
    fetchCollectorStatus();
    fetchCollectorActivity();
    const intervalHealth = setInterval(checkHealth, 30000);
    const intervalCollector = setInterval(() => {
      fetchCollectorStatus();
      if (showCollectorModal) {
        fetchCollectorActivity();
      }
    }, 4000);
    return () => {
      clearInterval(intervalHealth);
      clearInterval(intervalCollector);
    };
  }, [showCollectorModal]);

  // Close dropdown when clicking outside
  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) {
        setMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const handleManualRefresh = () => {
    onRefresh();
    fetchCollectorStatus();
    fetchCollectorActivity();
    setLastRefreshed(
      new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
    );
    checkHealth();
  };

  const handlePollCollectorNow = async () => {
    setIsPollingCollector(true);
    try {
      const res = await api.pollCollector();
      setCollectorStatus(res.status);
      await fetchCollectorActivity();
      onRefresh();
    } catch (e: any) {
      console.error('Failed to poll collector:', e);
    } finally {
      setIsPollingCollector(false);
    }
  };

  const handleStartConfigureAccess = async (channelName: string) => {
    try {
      setRemediationResult(null);
      setAuthError(null);
      setAdminPasswordInput('');
      const info = await api.getChannelPermissionInfo(channelName);
      setPermissionInfo(info);
      setSelectedChannelForRemediation(channelName);
      setShowInstructionsForChannel(null);

      // Pre-fill username if logged in user is admin, else 'admin'
      const defaultUser = user && user.role === 'admin' ? user.username : 'admin';
      setAdminUsernameInput(defaultUser);

      // If configuration is blocked (e.g. Public Demo Mode or uninitialized admin), keep step as idle
      if (!info.can_configure_permissions) {
        setRemediationStep('idle');
        return;
      }

      setRemediationStep('auth');
    } catch (err: any) {
      setAuthError(err.message || 'Failed to retrieve permission setup information.');
      setSelectedChannelForRemediation(channelName);
      setRemediationStep('idle');
    }
  };

  const handleAuthenticateAndAuthorize = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!selectedChannelForRemediation || !adminUsernameInput.trim() || !adminPasswordInput) return;
    setIsAuthenticating(true);
    setAuthError(null);
    try {
      const tokenRes = await api.requestPermissionToken(
        selectedChannelForRemediation,
        adminUsernameInput.trim(),
        adminPasswordInput
      );
      setPermissionToken(tokenRes.token);
      setAuthorizedAdmin(tokenRes.authorized_admin || adminUsernameInput.trim());
      setAdminPasswordInput(''); // Clear password from memory immediately
      setRemediationStep('confirm');
    } catch (err: any) {
      setAuthError(err.message || 'Administrator authentication failed. Please verify credentials.');
      setAdminPasswordInput(''); // Clear failed password
    } finally {
      setIsAuthenticating(false);
    }
  };

  const handleConfirmRemediation = async () => {
    if (!selectedChannelForRemediation || !permissionToken) return;
    setIsRequestingElevation(true);
    try {
      const res = await api.applyPermissionRemediation(selectedChannelForRemediation, permissionToken);
      setRemediationResult(res);
      setPermissionToken(null);
      setRemediationStep('idle');
      setSelectedChannelForRemediation(null);
      await fetchCollectorStatus();
      await fetchCollectorActivity();
    } catch (err: any) {
      setRemediationResult({
        success: false,
        channel_name: selectedChannelForRemediation,
        message: err.message || 'Elevation failed or was cancelled.',
      });
      setPermissionToken(null);
      setRemediationStep('idle');
      setSelectedChannelForRemediation(null);
    } finally {
      setIsRequestingElevation(false);
    }
  };

  const handleCancelRemediation = async () => {
    if (permissionToken) {
      try {
        await api.cancelPermissionRemediation(permissionToken);
      } catch {
        // ignore
      }
    }
    setSelectedChannelForRemediation(null);
    setPermissionToken(null);
    setPermissionInfo(null);
    setAuthorizedAdmin(null);
    setAdminPasswordInput('');
    setAuthError(null);
    setRemediationStep('idle');
  };

  const handleToggleInstructions = async (channelName: string) => {
    if (showInstructionsForChannel === channelName) {
      setShowInstructionsForChannel(null);
      return;
    }
    try {
      const info = await api.getChannelPermissionInfo(channelName);
      setPermissionInfo(info);
      setShowInstructionsForChannel(channelName);
    } catch {
      setShowInstructionsForChannel(null);
    }
  };

  const handleDismissRemediation = (channelName: string) => {
    setDismissedRemediationChannels((prev) => new Set(prev).add(channelName));
    if (showInstructionsForChannel === channelName) {
      setShowInstructionsForChannel(null);
    }
    if (selectedChannelForRemediation === channelName) {
      handleCancelRemediation();
    }
  };

  const handleCopyText = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2500);
  };

  const handleSignOut = async () => {
    setMenuOpen(false);
    await logout();
    if (onRouteChange) {
      onRouteChange('overview');
    }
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

      {/* Operations Telemetry Bar & Account System */}
      <div className="flex items-center gap-2.5 sm:gap-3">
        {/* Public Demo Badge or Authenticated Role Badge */}
        {!isAuthenticated ? (
          <div className="hidden sm:flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#101722]/85 border border-[#243140] text-[11px] font-mono text-[#94A3B8] backdrop-blur-sm">
            <Shield className="w-3.5 h-3.5 text-[#43D4F4]" />
            <span>PUBLIC DEMO</span>
            <span className="text-[#64748B] text-[10px]">(READ-ONLY)</span>
          </div>
        ) : (
          <div className="hidden sm:flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#101722]/85 border border-[#243140] text-[11px] font-mono text-[#71F0AB] backdrop-blur-sm">
            <span className="h-1.5 w-1.5 rounded-full bg-[#71F0AB] animate-pulse" />
            <span className="uppercase text-[10px] text-[#94A3B8]">OPERATOR:</span>
            <span className="font-semibold text-[#F8FAFC]">{user?.display_name || user?.username}</span>
            <span className="rounded bg-[#43D4F4]/15 border border-[#43D4F4]/30 px-1 py-0.2 text-[9px] text-[#43D4F4] uppercase font-bold">
              {role}
            </span>
          </div>
        )}

        {/* Local Machine Security Event Collector Pill */}
        {collectorStatus && (
          <button
            type="button"
            onClick={() => setShowCollectorModal(true)}
            title="Local Operating System Event Collector Status"
            className="hidden lg:flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#101722]/85 border border-[#243140] hover:border-[#43D4F4]/50 transition-all text-[11px] font-mono cursor-pointer backdrop-blur-sm"
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                collectorStatus.is_running
                  ? collectorStatus.permission_status === 'granted'
                    ? 'bg-[#71F0AB] animate-pulse'
                    : 'bg-[#F59E0B] animate-pulse'
                  : 'bg-[#64748B]'
              }`}
            />
            <span className="text-[#94A3B8] text-[10px] uppercase">LOCAL MONITOR:</span>
            <span className="font-semibold text-[#F8FAFC] truncate max-w-[120px]">
              {collectorStatus.machine_name}
            </span>
            <span
              className={`rounded px-1 py-0.2 text-[9px] uppercase font-bold ${
                collectorStatus.is_running
                  ? collectorStatus.permission_status === 'granted'
                    ? 'bg-[#71F0AB]/15 text-[#71F0AB] border border-[#71F0AB]/30'
                    : 'bg-[#F59E0B]/15 text-[#F59E0B] border border-[#F59E0B]/30'
                  : 'bg-[#64748B]/15 text-[#64748B] border border-[#64748B]/30'
              }`}
            >
              {collectorStatus.is_running
                ? collectorStatus.permission_status === 'granted'
                  ? 'ACTIVE'
                  : 'PARTIAL'
                : 'OFFLINE'}
            </span>
          </button>
        )}

        {/* Manual Refresh Action */}
        <button
          onClick={handleManualRefresh}
          disabled={isRefreshing}
          aria-label="Refresh data"
          title={`Last refreshed: ${lastRefreshed}`}
          className="flex items-center gap-1.5 px-2.5 sm:px-3 py-1 text-xs font-mono text-[#E2E8F0] rounded bg-[#101722]/85 border border-[#243140] hover:border-[#324458] hover:bg-[#151E2B] transition-all cursor-pointer disabled:opacity-50 backdrop-blur-sm"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin text-[#43D4F4]' : 'text-[#64748B]'}`} />
          <span className="text-[11px] font-semibold hidden md:inline">Refresh</span>
          <span className="hidden lg:inline text-[10px] text-[#64748B] ml-1">({lastRefreshed})</span>
        </button>

        {/* Account Menu / Sign In Buttons */}
        {isAuthenticated ? (
          <div className="relative" ref={menuRef}>
            <button
              onClick={() => setMenuOpen(!menuOpen)}
              className="flex items-center gap-2 rounded bg-[#101722]/85 border border-[#243140] hover:border-[#43D4F4]/50 px-2.5 py-1 text-xs font-mono text-[#F8FAFC] transition-all cursor-pointer backdrop-blur-sm"
            >
              <div className="flex h-5 w-5 items-center justify-center rounded-full bg-[#43D4F4]/20 border border-[#43D4F4]/40 text-[10px] font-bold text-[#43D4F4]">
                {user?.username?.substring(0, 1).toUpperCase()}
              </div>
              <span className="hidden sm:inline text-[11px] font-medium">{user?.username}</span>
              <ChevronDown className="h-3 w-3 text-[#64748B]" />
            </button>

            {menuOpen && (
              <div className="absolute right-0 mt-2 w-56 rounded-xl border border-[#243140] bg-[#0C111A]/95 p-2 shadow-2xl backdrop-blur-xl font-mono text-xs z-50">
                <div className="border-b border-[#243140] px-3 py-2">
                  <div className="font-semibold text-[#F8FAFC] truncate">{user?.display_name}</div>
                  <div className="text-[10px] text-[#64748B] truncate">{user?.email}</div>
                  <div className="mt-1 flex items-center gap-1.5">
                    <span className="text-[9px] uppercase tracking-wider text-[#94A3B8]">Role:</span>
                    <span className="text-[9px] font-bold uppercase text-[#43D4F4]">{role}</span>
                  </div>
                </div>

                <div className="py-1">
                  <button
                    onClick={() => {
                      setMenuOpen(false);
                      if (onRouteChange) onRouteChange('profile');
                    }}
                    className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-[#94A3B8] hover:bg-[#101722] hover:text-[#F8FAFC] cursor-pointer transition-colors"
                  >
                    <User className="h-3.5 w-3.5 text-[#43D4F4]" />
                    <span>Operator Profile</span>
                  </button>

                  <button
                    onClick={() => {
                      setMenuOpen(false);
                      if (onRouteChange) onRouteChange('settings');
                    }}
                    className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-[#94A3B8] hover:bg-[#101722] hover:text-[#F8FAFC] cursor-pointer transition-colors"
                  >
                    <Settings className="h-3.5 w-3.5 text-[#71F0AB]" />
                    <span>System Settings</span>
                  </button>
                </div>

                <div className="border-t border-[#243140] pt-1">
                  <button
                    onClick={handleSignOut}
                    className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-rose-400 hover:bg-rose-500/10 cursor-pointer transition-colors"
                  >
                    <LogOut className="h-3.5 w-3.5" />
                    <span>Sign Out</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="flex items-center gap-1.5">
            <button
              onClick={() => onRouteChange && onRouteChange('login')}
              className="flex items-center gap-1.5 rounded bg-[#101722]/85 border border-[#243140] hover:border-[#43D4F4] hover:bg-[#151E2B] px-2.5 sm:px-3 py-1 text-xs font-mono text-[#43D4F4] transition-all cursor-pointer backdrop-blur-sm"
            >
              <LogIn className="h-3.5 w-3.5" />
              <span className="text-[11px] font-semibold">Sign In</span>
            </button>

            {registrationEnabled && (
              <button
                onClick={() => onRouteChange && onRouteChange('register')}
                className="hidden sm:flex items-center gap-1.5 rounded bg-[#71F0AB]/10 border border-[#71F0AB]/30 hover:bg-[#71F0AB]/20 px-2.5 py-1 text-xs font-mono text-[#71F0AB] transition-all cursor-pointer backdrop-blur-sm"
              >
                <UserPlus className="h-3.5 w-3.5" />
                <span className="text-[11px] font-semibold">Create Account</span>
              </button>
            )}
          </div>
        )}
      </div>

      {/* Collector Diagnostics & Permissions Modal rendered at document body via Portal */}
      {showCollectorModal && collectorStatus && createPortal(
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="collector-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center p-2 sm:p-4 bg-black/80 backdrop-blur-md overflow-hidden"
          onClick={(e) => {
            if (e.target === e.currentTarget && !isRequestingElevation) {
              setShowCollectorModal(false);
            }
          }}
        >
          <div
            className="relative flex flex-col rounded-2xl border border-[#243140] bg-[#0C111A] shadow-2xl font-mono text-xs overflow-hidden"
            style={{
              width: 'min(920px, calc(100vw - 32px))',
              maxHeight: 'min(calc(100dvh - 32px), calc(100vh - 32px))',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            {/* Modal Header (Fixed, Non-Clipping) */}
            <div className="flex items-center justify-between border-b border-[#243140] px-4 py-3 sm:px-5 sm:py-3.5 shrink-0 bg-[#0C111A]">
              <div className="flex items-center gap-3 min-w-0">
                <div className="flex h-8 w-8 sm:h-9 sm:w-9 items-center justify-center rounded-xl bg-[#43D4F4]/15 border border-[#43D4F4]/30 text-[#43D4F4] shrink-0">
                  <Activity className="h-4 w-4 sm:h-4.5 sm:w-4.5" />
                </div>
                <div className="min-w-0">
                  <h2 id="collector-modal-title" className="text-xs sm:text-sm font-bold text-[#F8FAFC] truncate">
                    Local OS Event Collector
                  </h2>
                  <p className="text-[10px] sm:text-[11px] text-[#94A3B8] truncate">
                    Windows Event Log Telemetry &middot; <span className="text-[#43D4F4] font-semibold">{collectorStatus.machine_name}</span>
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setShowCollectorModal(false)}
                aria-label="Close collector dialog"
                className="rounded-lg p-1.5 text-[#64748B] hover:text-[#F8FAFC] hover:bg-[#16202E] border border-transparent hover:border-[#243140] cursor-pointer transition-colors focus-visible:ring-1 focus-visible:ring-[#43D4F4] focus:outline-none shrink-0"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {/* Scrollable Modal Body */}
            <div className="p-3.5 sm:p-5 space-y-3.5 sm:space-y-4 overflow-y-auto overscroll-contain flex-1 min-h-0">
              {/* Top Overview: Landscape 2-Column Summary */}
              <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
                {/* Left: Guardrail Banner & Metrics */}
                <div className="md:col-span-5 flex flex-col gap-2.5">
                  {/* Host-Local Boundary Guardrail */}
                  <div className="flex items-start gap-2 p-2.5 rounded-xl bg-[#101722] border border-[#243140] text-[10px] text-[#94A3B8] leading-relaxed">
                    <Info className="w-3.5 h-3.5 text-[#43D4F4] shrink-0 mt-0.5" />
                    <div>
                      <span className="font-bold text-[#F8FAFC]">Host-Local Boundary: </span>
                      Strictly monitors genuine security events from the local machine (<span className="text-[#43D4F4] font-semibold">{collectorStatus.machine_name}</span>).
                    </div>
                  </div>

                  {/* Quick Metrics Grid */}
                  <div className="grid grid-cols-2 gap-2 flex-1">
                    <div className="p-2.5 rounded-xl border border-[#243140] bg-[#101722]/60 flex flex-col justify-between">
                      <div className="text-[9px] text-[#64748B] uppercase">COLLECTOR STATE</div>
                      <div className="mt-1 font-bold text-[#71F0AB] flex items-center gap-1.5 text-xs">
                        <span className="h-1.5 w-1.5 rounded-full bg-[#71F0AB] animate-pulse" />
                        {collectorStatus.is_running ? 'RUNNING' : 'PAUSED'}
                      </div>
                    </div>
                    <div className="p-2.5 rounded-xl border border-[#243140] bg-[#101722]/60 flex flex-col justify-between">
                      <div className="text-[9px] text-[#64748B] uppercase">PERMISSIONS</div>
                      <div className="mt-1 font-bold uppercase text-[#43D4F4] text-xs truncate">
                        {collectorStatus.permission_status}
                      </div>
                    </div>
                    <div className="p-2.5 rounded-xl border border-[#243140] bg-[#101722]/60 flex flex-col justify-between">
                      <div className="text-[9px] text-[#64748B] uppercase">EVENTS RECORDED</div>
                      <div className="mt-1 font-bold text-[#F8FAFC] text-xs">{collectorStatus.events_collected_total}</div>
                    </div>
                    <div className="p-2.5 rounded-xl border border-[#243140] bg-[#101722]/60 flex flex-col justify-between">
                      <div className="text-[9px] text-[#64748B] uppercase">ALERTS GENERATED</div>
                      <div className="mt-1 font-bold text-[#F59E0B] text-xs">{collectorStatus.alerts_generated_total}</div>
                    </div>
                  </div>
                </div>

                {/* Right: Real Event Activity Timeline Chart */}
                <div className="md:col-span-7 rounded-xl border border-[#243140] bg-[#101722]/80 p-3 flex flex-col justify-between space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <div className="font-bold text-[#F8FAFC] flex items-center gap-1.5">
                      <Activity className="w-3.5 h-3.5 text-[#43D4F4]" />
                      <span>Collection Activity</span>
                    </div>
                    <span className="text-[10px] text-[#64748B]">
                      {collectorActivity?.total_windows_events ?? collectorStatus.events_collected_total} Ingested Events
                    </span>
                  </div>

                  {collectorActivity && collectorActivity.buckets.length > 0 ? (
                    <div className="space-y-1.5 flex-1 flex flex-col justify-end">
                      <div className="h-20 sm:h-24 w-full bg-[#080B10] rounded-lg border border-[#243140]/60 p-2 flex items-end gap-1 overflow-hidden">
                        {(() => {
                          const maxCount = Math.max(...collectorActivity.buckets.map((b) => b.count), 1);
                          return collectorActivity.buckets.map((b, idx) => {
                            const heightPct = Math.max(8, Math.round((b.count / maxCount) * 100));
                            return (
                              <div
                                key={idx}
                                className="flex-1 flex flex-col justify-end items-center h-full group relative min-w-[5px]"
                              >
                                <div
                                  style={{ height: `${heightPct}%` }}
                                  className={`w-full rounded-t transition-all ${
                                    b.windows_count > 0 ? 'bg-[#43D4F4] group-hover:bg-[#71F0AB]' : 'bg-[#64748B]/50'
                                  }`}
                                />
                                {/* Hover Tooltip */}
                                <div className="absolute bottom-full mb-1 hidden group-hover:flex flex-col items-center z-20 pointer-events-none whitespace-nowrap bg-[#101722] border border-[#243140] text-[9px] px-2 py-1 rounded shadow-lg text-[#F8FAFC]">
                                  <span className="font-bold text-[#71F0AB]">{b.count} events</span>
                                  <span className="text-[#94A3B8]">
                                    {new Date(b.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                                  </span>
                                </div>
                              </div>
                            );
                          });
                        })()}
                      </div>
                      <div className="flex items-center justify-between text-[9px] text-[#64748B] px-1">
                        <span>
                          {new Date(collectorActivity.buckets[0].timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                        </span>
                        <span className="hidden sm:inline">Timeline (Persisted Windows & Security Events)</span>
                        <span>
                          {new Date(collectorActivity.buckets[collectorActivity.buckets.length - 1].timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                        </span>
                      </div>
                    </div>
                  ) : (
                    <div className="h-20 sm:h-24 w-full bg-[#080B10] rounded-lg border border-[#243140]/60 flex flex-col items-center justify-center text-center p-2.5">
                      <span className="text-[10px] text-[#94A3B8]">No Ingested Events in Selected Interval</span>
                      <span className="text-[9px] text-[#64748B] mt-0.5">
                        Windows Event Log telemetry charted automatically as events occur on this machine.
                      </span>
                    </div>
                  )}
                </div>
              </div>

              {/* Monitored Channels Detail Section */}
              <div className="space-y-2.5">
                <div className="text-[11px] font-bold uppercase text-[#E2E8F0] tracking-wider flex items-center justify-between">
                  <span>Monitored Event Channels</span>
                  <span className="text-[10px] text-[#64748B] font-normal lowercase">
                    {collectorStatus.channels.filter((c) => c.accessible).length} of {collectorStatus.channels.length} accessible
                  </span>
                </div>

                <div className="space-y-2.5">
                  {collectorStatus.channels.map((ch: CollectorChannelStatus) => {
                    const statusLabel = ch.status || (ch.accessible ? 'HEALTHY' : 'ERROR');
                    const health = (() => {
                      switch (statusLabel) {
                        case 'HEALTHY':
                          return {
                            label: 'HEALTHY',
                            badgeClass: 'bg-[#71F0AB]/15 text-[#71F0AB] border border-[#71F0AB]/30',
                          };
                        case 'NO_EVENTS':
                          return {
                            label: 'NO_EVENTS',
                            badgeClass: 'bg-[#43D4F4]/15 text-[#43D4F4] border border-[#43D4F4]/30',
                          };
                        case 'PERMISSION_DENIED':
                          return {
                            label: 'PERMISSION_DENIED',
                            badgeClass: 'bg-amber-500/15 text-amber-400 border border-amber-500/30',
                          };
                        case 'DISABLED':
                          return {
                            label: 'DISABLED',
                            badgeClass: 'bg-[#64748B]/15 text-[#94A3B8] border border-[#64748B]/30',
                          };
                        case 'NOT_INSTALLED':
                          return {
                            label: 'NOT_INSTALLED',
                            badgeClass: 'bg-[#64748B]/15 text-[#94A3B8] border border-[#64748B]/30',
                          };
                        default:
                          return {
                            label: ch.accessible ? 'HEALTHY' : 'ERROR',
                            badgeClass: ch.accessible
                              ? 'bg-[#71F0AB]/15 text-[#71F0AB] border border-[#71F0AB]/30'
                              : 'bg-[#EF4444]/15 text-[#EF4444] border border-[#EF4444]/30',
                          };
                      }
                    })();

                    const isDenied = statusLabel === 'PERMISSION_DENIED' || (!ch.accessible && (ch.error || '').toLowerCase().includes('denied'));
                    const isDismissed = dismissedRemediationChannels.has(ch.channel_name);
                    const isConfiguring = selectedChannelForRemediation === ch.channel_name;
                    const isShowingInstructions = showInstructionsForChannel === ch.channel_name;

                    // If channel is denied, render 2-column landscape layout for metadata vs. permission actions
                    if (isDenied) {
                      return (
                        <div
                          key={ch.channel_name}
                          className="p-3.5 sm:p-4 rounded-xl border border-[#243140] bg-[#101722]/80 space-y-3"
                        >
                          <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5 sm:gap-4">
                            {/* Left Column: Channel Identity, Description & Telemetry */}
                            <div className="md:col-span-5 flex flex-col justify-between space-y-2.5">
                              <div>
                                <div className="flex items-start justify-between gap-2">
                                  <div className="font-semibold text-xs text-[#F8FAFC] flex items-center gap-2">
                                    <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                                    <span className="break-words">{ch.display_name}</span>
                                  </div>
                                  <span className={`rounded px-1.5 py-0.5 text-[9px] uppercase font-bold shrink-0 ${health.badgeClass}`}>
                                    {health.label}
                                  </span>
                                </div>
                                <div className="text-[10px] text-[#64748B] mt-0.5 break-all">
                                  Channel: {ch.channel_name}
                                </div>
                                {ch.event_ids && ch.event_ids.length > 0 && (
                                  <div className="mt-1.5 flex flex-wrap gap-1">
                                    <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-[#16202E] border border-[#243140] text-[#94A3B8]">
                                      Target IDs: {ch.event_ids.join(', ')}
                                    </span>
                                  </div>
                                )}
                                <div className="text-[11px] text-[#94A3B8] leading-relaxed mt-2">
                                  {ch.description}
                                </div>
                              </div>

                              {/* Telemetry Metrics */}
                              <div className="flex flex-wrap items-center gap-3 text-[10px] text-[#64748B] pt-2 border-t border-[#243140]/60">
                                <div>
                                  Last Record: <span className="text-[#E2E8F0] font-semibold">{ch.last_record_id}</span>
                                </div>
                                <div>
                                  Events: <span className="text-[#E2E8F0] font-semibold">{ch.events_collected}</span>
                                </div>
                                <div>
                                  Last Event: <span className="text-[#E2E8F0]">{ch.last_event_time ? new Date(ch.last_event_time).toLocaleTimeString() : 'None'}</span>
                                </div>
                              </div>
                            </div>

                            {/* Right Column: Permission Boundary & Remediation Actions */}
                            <div className="md:col-span-7 flex flex-col justify-between space-y-2.5 border-t md:border-t-0 md:border-l border-[#243140]/60 pt-2.5 md:pt-0 md:pl-3.5">
                              {/* Alert Explanation Banner */}
                              <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/20 text-[11px] text-amber-300 space-y-1">
                                <div className="font-bold flex items-center justify-between text-amber-400">
                                  <span className="flex items-center gap-1.5">
                                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                                    <span>Operating System Permission Boundary</span>
                                  </span>
                                  {isDismissed && (
                                    <button
                                      type="button"
                                      onClick={() => setDismissedRemediationChannels((prev) => {
                                        const next = new Set(prev);
                                        next.delete(ch.channel_name);
                                        return next;
                                      })}
                                      className="text-[10px] text-[#43D4F4] hover:underline cursor-pointer"
                                    >
                                      Show Options
                                    </button>
                                  )}
                                </div>
                                <p className="text-[#E2E8F0] text-[10px] leading-relaxed">
                                  TraceProof runs as a standard user process and does not have read access to the Windows Security event log.
                                  Administrative elevation or membership in the local <strong className="text-amber-300">Event Log Readers</strong> group is required.
                                </p>
                              </div>

                              {/* Options Bar: Configure Access / View Instructions / Not Now */}
                              {!isDismissed && !isConfiguring && (
                                <div className="flex items-center justify-between gap-2 pt-1 flex-wrap">
                                  <div className="flex items-center gap-2">
                                    {ch.remediation_available && (
                                      collectorStatus?.can_configure_permissions === false ? (
                                        <button
                                          type="button"
                                          onClick={() => handleStartConfigureAccess(ch.channel_name)}
                                          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#16202E] border border-[#243140] hover:border-[#324458] text-[#94A3B8] text-xs cursor-pointer transition-all shadow-sm"
                                          title="Click to view operating mode restrictions"
                                        >
                                          <Lock className="w-3.5 h-3.5 text-[#F59E0B] shrink-0" />
                                          <span>Configure Access (Demo Mode)</span>
                                        </button>
                                      ) : (
                                        <button
                                          type="button"
                                          onClick={() => handleStartConfigureAccess(ch.channel_name)}
                                          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#43D4F4]/15 border border-[#43D4F4]/40 hover:bg-[#43D4F4]/25 text-[#43D4F4] text-xs font-semibold cursor-pointer transition-all shadow-sm focus-visible:ring-1 focus-visible:ring-[#43D4F4]"
                                        >
                                          <Key className="w-3.5 h-3.5 shrink-0" />
                                          <span>Configure Access</span>
                                        </button>
                                      )
                                    )}
                                    <button
                                      type="button"
                                      onClick={() => handleToggleInstructions(ch.channel_name)}
                                      className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#16202E] border border-[#243140] hover:border-[#324458] text-[#E2E8F0] text-xs cursor-pointer transition-colors focus-visible:ring-1 focus-visible:ring-[#43D4F4]"
                                    >
                                      <span>{isShowingInstructions ? 'Hide Instructions' : 'View Instructions'}</span>
                                    </button>
                                  </div>
                                  <button
                                    type="button"
                                    onClick={() => handleDismissRemediation(ch.channel_name)}
                                    className="text-[10px] text-[#64748B] hover:text-[#94A3B8] cursor-pointer transition-colors"
                                  >
                                    Not Now
                                  </button>
                                </div>
                              )}

                              {/* 1A. OPERATING MODE / PREREQUISITE GUARDRAIL CARD */}
                              {isConfiguring && permissionInfo && !permissionInfo.can_configure_permissions && (
                                <div className="p-3 sm:p-3.5 rounded-xl border border-amber-500/40 bg-[#080B10] space-y-2.5 font-mono text-xs">
                                  <div className="flex items-center justify-between border-b border-[#243140] pb-2">
                                    <div className="text-xs font-bold text-amber-400 flex items-center gap-1.5">
                                      <Lock className="w-4 h-4 shrink-0" />
                                      <span>Administrative Configuration Blocked</span>
                                    </div>
                                    <button
                                      type="button"
                                      onClick={handleCancelRemediation}
                                      className="text-[#64748B] hover:text-[#F8FAFC] text-[10px] cursor-pointer"
                                    >
                                      Dismiss
                                    </button>
                                  </div>

                                  <div className="p-2.5 rounded-lg bg-[#101722] border border-[#243140] space-y-2 text-[11px] leading-relaxed">
                                    <div className="flex items-center justify-between text-[10px]">
                                      <span className="text-[#94A3B8]">Operating Mode:</span>
                                      <span className="px-2 py-0.5 rounded uppercase font-bold text-amber-400 bg-amber-500/10 border border-amber-500/30">
                                        {permissionInfo.operating_mode === 'public_demo' ? 'Public Demo Mode' : permissionInfo.operating_mode}
                                      </span>
                                    </div>

                                    <p className="text-amber-200/90 text-[10px]">
                                      {permissionInfo.remediation_disabled_reason || 'Administrative Windows configuration changes are restricted.'}
                                    </p>

                                    {permissionInfo.operating_mode === 'public_demo' && (
                                      <div className="pt-2 border-t border-[#243140]/60 text-[10px] text-[#94A3B8] space-y-1">
                                        <span className="text-[#43D4F4] font-semibold block">To Enable Privileged Local Monitoring:</span>
                                        <p>
                                          Configure environment variable <code className="text-[#71F0AB] bg-[#0A0E17] px-1 py-0.5 rounded border border-[#243140]">TRACEPROOF_OPERATING_MODE=local_monitoring</code> on the monitored host before launching TraceProof.
                                        </p>
                                      </div>
                                    )}

                                    {!permissionInfo.admin_initialized && (
                                      <div className="pt-2 border-t border-[#243140]/60 text-[10px] text-[#94A3B8] space-y-1">
                                        <span className="text-[#71F0AB] font-semibold block">CLI Administrator Setup Required:</span>
                                        <code className="text-[#E2E8F0] select-all bg-[#0A0E17] px-1.5 py-0.5 rounded border border-[#243140] block">
                                          python -m traceproof.cli admin init
                                        </code>
                                      </div>
                                    )}
                                  </div>

                                  <div className="flex items-center justify-end pt-1">
                                    <button
                                      type="button"
                                      onClick={handleCancelRemediation}
                                      className="px-3 py-1.5 rounded-lg bg-[#101722] border border-[#243140] hover:border-[#324458] text-[#E2E8F0] text-xs cursor-pointer transition-colors"
                                    >
                                      Understood
                                    </button>
                                  </div>
                                </div>
                              )}

                              {/* 1B. IN-APP ADMINISTRATOR AUTHENTICATION CHALLENGE */}
                              {isConfiguring && permissionInfo && permissionInfo.can_configure_permissions && remediationStep === 'auth' && (
                                <form
                                  onSubmit={handleAuthenticateAndAuthorize}
                                  className="p-3 sm:p-3.5 rounded-xl border border-[#43D4F4]/40 bg-[#080B10] space-y-3 font-mono text-xs"
                                >
                                  <div className="flex items-center justify-between border-b border-[#243140] pb-2">
                                    <div className="text-xs font-bold text-[#43D4F4] flex items-center gap-1.5">
                                      <Shield className="w-4 h-4 shrink-0" />
                                      <span>Administrator Authorization Required</span>
                                    </div>
                                    <button
                                      type="button"
                                      onClick={handleCancelRemediation}
                                      disabled={isAuthenticating}
                                      className="text-[#64748B] hover:text-[#F8FAFC] text-[10px] cursor-pointer"
                                    >
                                      Cancel
                                    </button>
                                  </div>

                                  <div className="text-[11px] text-[#94A3B8] leading-relaxed">
                                    Authenticating as a TraceProof administrator is required to authorize Windows event-log permission changes for <span className="text-[#F8FAFC] font-semibold">{permissionInfo.display_name}</span>.
                                  </div>

                                  {/* Input Fields */}
                                  <div className="space-y-2.5">
                                    <div>
                                      <label className="block text-[10px] text-[#94A3B8] uppercase tracking-wider mb-1">
                                        Administrator Username / Identifier
                                      </label>
                                      <input
                                        type="text"
                                        required
                                        value={adminUsernameInput}
                                        onChange={(e) => setAdminUsernameInput(e.target.value)}
                                        disabled={isAuthenticating}
                                        placeholder="admin"
                                        className="w-full rounded-lg bg-[#101722] border border-[#243140] px-3 py-1.5 text-xs text-[#F8FAFC] placeholder-[#64748B] focus:border-[#43D4F4] focus:outline-none transition-colors"
                                      />
                                    </div>

                                    <div>
                                      <label className="block text-[10px] text-[#94A3B8] uppercase tracking-wider mb-1">
                                        Administrator Password
                                      </label>
                                      <div className="relative">
                                        <input
                                          type={showAdminPassword ? 'text' : 'password'}
                                          required
                                          value={adminPasswordInput}
                                          onChange={(e) => setAdminPasswordInput(e.target.value)}
                                          disabled={isAuthenticating}
                                          placeholder="Enter administrator password"
                                          autoComplete="current-password"
                                          className="w-full rounded-lg bg-[#101722] border border-[#243140] px-3 py-1.5 pr-9 text-xs text-[#F8FAFC] placeholder-[#64748B] focus:border-[#43D4F4] focus:outline-none transition-colors"
                                        />
                                        <button
                                          type="button"
                                          onClick={() => setShowAdminPassword(!showAdminPassword)}
                                          tabIndex={-1}
                                          aria-label={showAdminPassword ? 'Hide password' : 'Show password'}
                                          className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#64748B] hover:text-[#E2E8F0] cursor-pointer"
                                        >
                                          {showAdminPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                                        </button>
                                      </div>
                                    </div>
                                  </div>

                                  {/* Separation of Duties Notice */}
                                  <div className="p-2 rounded-lg bg-[#101722] border border-[#243140] text-[10px] text-[#94A3B8] space-y-1 leading-relaxed">
                                    <div className="flex items-center gap-1.5 font-bold text-[#43D4F4]">
                                      <Info className="w-3.5 h-3.5 shrink-0" />
                                      <span>Two-Layer Authorization Architecture:</span>
                                    </div>
                                    <p>
                                      <strong>1. Application Layer:</strong> Verifies TraceProof administrative privileges and generates a single-use 60s authorization token.
                                    </p>
                                    <p>
                                      <strong>2. OS Elevation Layer:</strong> Windows UAC elevation will prompt natively in the next step. Never enter your Windows password here.
                                    </p>
                                  </div>

                                  {/* Error Alert */}
                                  {authError && (
                                    <div className="p-2 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-[10px] flex items-start gap-1.5">
                                      <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5 text-rose-400" />
                                      <span className="leading-relaxed">{authError}</span>
                                    </div>
                                  )}

                                  {/* Action Buttons */}
                                  <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#243140]">
                                    <button
                                      type="button"
                                      onClick={handleCancelRemediation}
                                      disabled={isAuthenticating}
                                      className="px-3 py-1.5 rounded-lg bg-[#101722] border border-[#243140] hover:border-[#324458] text-[#94A3B8] text-xs cursor-pointer transition-colors"
                                    >
                                      Cancel
                                    </button>
                                    <button
                                      type="submit"
                                      disabled={isAuthenticating || !adminUsernameInput.trim() || !adminPasswordInput}
                                      className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#43D4F4] hover:bg-[#38BDF8] text-[#080B10] text-xs font-semibold cursor-pointer transition-colors disabled:opacity-50"
                                    >
                                      {isAuthenticating ? (
                                        <>
                                          <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                                          <span>Authenticating...</span>
                                        </>
                                      ) : (
                                        <>
                                          <Key className="w-3.5 h-3.5" />
                                          <span>Authenticate & Authorize</span>
                                        </>
                                      )}
                                    </button>
                                  </div>
                                </form>
                              )}

                              {/* 1C. FINAL REVIEW & CONFIRM (Post-Authentication Elevation Step) */}
                              {isConfiguring && permissionInfo && remediationStep === 'confirm' && permissionToken && (
                                <div className="p-3 sm:p-3.5 rounded-xl border border-[#71F0AB]/40 bg-[#080B10] space-y-2.5 font-mono text-xs">
                                  <div className="flex items-center justify-between border-b border-[#243140] pb-2">
                                    <div className="text-xs font-bold text-[#71F0AB] flex items-center gap-1.5">
                                      <ShieldCheck className="w-4 h-4 shrink-0" />
                                      <span>Confirm Windows Permission Configuration</span>
                                    </div>
                                    <button
                                      type="button"
                                      onClick={handleCancelRemediation}
                                      disabled={isRequestingElevation}
                                      className="text-[#64748B] hover:text-[#F8FAFC] text-[10px] cursor-pointer"
                                    >
                                      Cancel
                                    </button>
                                  </div>

                                  {/* Authorized Administrator Badge */}
                                  <div className="flex items-center justify-between p-2 rounded-lg bg-[#71F0AB]/10 border border-[#71F0AB]/20 text-[10px]">
                                    <div className="flex items-center gap-1.5 text-[#71F0AB] font-semibold">
                                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                                      <span>Authorized TraceProof Administrator:</span>
                                    </div>
                                    <span className="font-bold text-[#F8FAFC] bg-[#0A0E17] px-2 py-0.5 rounded border border-[#243140]">
                                      {authorizedAdmin}
                                    </span>
                                  </div>

                                  <div className="space-y-2 text-[11px] leading-relaxed">
                                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[10px]">
                                      <div className="p-2 rounded bg-[#101722] border border-[#243140]">
                                        <span className="text-[#64748B] block uppercase text-[9px]">Target Channel</span>
                                        <span className="font-semibold text-[#F8FAFC]">{permissionInfo.display_name}</span>
                                      </div>
                                      <div className="p-2 rounded bg-[#101722] border border-[#243140]">
                                        <span className="text-[#64748B] block uppercase text-[9px]">Requested Permission</span>
                                        <span className="font-semibold text-[#71F0AB]">{permissionInfo.requested_permission}</span>
                                      </div>
                                    </div>

                                    <div className="p-2 rounded bg-[#101722] border border-[#243140] space-y-1">
                                      <span className="text-[#43D4F4] font-semibold block text-[10px]">Reason & Operational Impact</span>
                                      <p className="text-[#94A3B8] text-[10px]">{permissionInfo.reason}</p>
                                      <p className="text-[#E2E8F0] text-[10px] pt-1 border-t border-[#243140]/60">
                                        {permissionInfo.impact}
                                      </p>
                                    </div>

                                    <div className="p-2 rounded bg-amber-500/10 border border-amber-500/20 text-amber-300 text-[10px] space-y-1">
                                      <div className="font-bold flex items-center gap-1 text-amber-400">
                                        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                                        <span>Next Step: Native Windows UAC Elevation</span>
                                      </div>
                                      <p className="leading-relaxed text-[9px] text-[#E2E8F0]">
                                        Clicking <strong>Confirm & Elevate (UAC)</strong> invokes Windows PowerShell with administrative elevation. Windows will display its interactive User Account Control prompt. Only read-only membership in 'Event Log Readers' will be granted. If you decline the prompt, no changes are made.
                                      </p>
                                    </div>
                                  </div>

                                  <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#243140] flex-wrap">
                                    <button
                                      type="button"
                                      onClick={handleCancelRemediation}
                                      disabled={isRequestingElevation}
                                      className="px-2.5 py-1.5 rounded-lg bg-[#101722] border border-[#243140] hover:border-[#324458] text-[#94A3B8] text-xs cursor-pointer transition-colors"
                                    >
                                      Cancel
                                    </button>
                                    <button
                                      type="button"
                                      onClick={handleConfirmRemediation}
                                      disabled={isRequestingElevation}
                                      className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#71F0AB] hover:bg-[#5CE097] text-[#080B10] text-xs font-semibold cursor-pointer transition-colors disabled:opacity-50"
                                    >
                                      {isRequestingElevation ? (
                                        <>
                                          <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                                          <span>Elevating (UAC Prompt Active)...</span>
                                        </>
                                      ) : (
                                        <>
                                          <CheckCircle2 className="w-3.5 h-3.5" />
                                          <span>Confirm & Elevate (UAC)</span>
                                        </>
                                      )}
                                    </button>
                                  </div>
                                </div>
                              )}

                              {/* 2. REMEDIATION RESULT BANNER */}
                              {remediationResult && remediationResult.channel_name === ch.channel_name && (
                                <div
                                  className={`p-3 rounded-xl border text-[11px] font-mono space-y-2 ${
                                    remediationResult.success
                                      ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                                      : remediationResult.cancelled
                                      ? 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                                      : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
                                  }`}
                                >
                                  <div className="font-bold flex items-center justify-between">
                                    <span className="flex items-center gap-1.5">
                                      {remediationResult.success ? (
                                        <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                                      ) : (
                                        <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                                      )}
                                      <span>
                                        {remediationResult.success
                                          ? 'Permission Setup Successful'
                                          : remediationResult.cancelled
                                          ? 'Elevation Cancelled or Declined'
                                          : 'Configuration Incomplete'}
                                      </span>
                                    </span>
                                    <button
                                      type="button"
                                      onClick={() => setRemediationResult(null)}
                                      className="text-[10px] hover:underline cursor-pointer opacity-75"
                                    >
                                      Dismiss
                                    </button>
                                  </div>

                                  <p className="text-[10px] leading-relaxed text-[#E2E8F0]">
                                    {remediationResult.message}
                                  </p>

                                  {remediationResult.success && (
                                    <div className="pt-1 border-t border-emerald-500/20 text-[10px] text-emerald-200 space-y-1">
                                      <div className="font-semibold text-emerald-400">Verification & Token Note:</div>
                                      <p>
                                        Windows processes only acquire new group memberships during new logon sessions. Please sign out of Windows and log back in (or restart your machine). TraceProof will then read the Security channel on startup.
                                      </p>
                                      {remediationResult.rollback_command && (
                                        <div className="mt-2 text-[9px] text-[#94A3B8]">
                                          <span>Undo / Rollback Command: </span>
                                          <code className="text-[#E2E8F0] select-all bg-[#080B10] px-1 py-0.5 rounded border border-[#243140] break-all">
                                            {remediationResult.rollback_command}
                                          </code>
                                        </div>
                                      )}
                                    </div>
                                  )}
                                </div>
                              )}

                              {/* 3. INSTRUCTIONS EXPANDED VIEW */}
                              {isShowingInstructions && permissionInfo && (
                                <div className="p-3 sm:p-3.5 rounded-xl border border-[#243140] bg-[#080B10] space-y-2.5 font-mono text-xs">
                                  <div className="flex items-center justify-between border-b border-[#243140] pb-2">
                                    <div className="font-bold text-[#F8FAFC] flex items-center gap-1.5 text-xs">
                                      <Terminal className="w-3.5 h-3.5 text-[#43D4F4] shrink-0" />
                                      <span>Manual Permission Instructions</span>
                                    </div>
                                    <button
                                      type="button"
                                      onClick={() => setShowInstructionsForChannel(null)}
                                      className="text-[#64748B] hover:text-[#F8FAFC] text-[10px] cursor-pointer"
                                    >
                                      Close
                                    </button>
                                  </div>

                                  <div className="space-y-1.5 text-[11px] text-[#94A3B8]">
                                    {permissionInfo.manual_instructions.map((step, idx) => (
                                      <div key={idx} className="flex items-start gap-1.5">
                                        <span className="text-[#43D4F4] font-bold shrink-0">{idx + 1}.</span>
                                        <span className="text-[#E2E8F0] text-[10px]">{step.replace(/^\d+\.\s*/, '')}</span>
                                      </div>
                                    ))}
                                  </div>

                                  {/* Manual Command Box with Copy Button */}
                                  <div className="p-2 rounded-lg bg-[#101722] border border-[#243140] flex items-center justify-between gap-2">
                                    <code className="text-[10px] text-[#71F0AB] font-mono select-all overflow-x-auto break-all">
                                      {permissionInfo.manual_command}
                                    </code>
                                    <button
                                      type="button"
                                      onClick={() => handleCopyText(permissionInfo.manual_command, 'manual')}
                                      className="px-2 py-1 rounded bg-[#16202E] border border-[#243140] hover:border-[#43D4F4] text-[10px] text-[#43D4F4] shrink-0 cursor-pointer transition-colors focus-visible:ring-1 focus-visible:ring-[#43D4F4]"
                                    >
                                      {copiedKey === 'manual' ? 'Copied!' : 'Copy'}
                                    </button>
                                  </div>

                                  {/* Audit Prerequisites */}
                                  {permissionInfo.audit_prerequisites && permissionInfo.audit_prerequisites.length > 0 && (
                                    <div className="pt-2 border-t border-[#243140]/60 space-y-1 text-[10px]">
                                      <div className="font-bold text-[#E2E8F0] flex items-center gap-1 text-[10px]">
                                        <Info className="w-3 h-3 text-[#43D4F4] shrink-0" />
                                        <span>Audit Policy Prerequisites (secpol.msc):</span>
                                      </div>
                                      <ul className="list-disc pl-4 space-y-0.5 text-[#94A3B8] text-[9px] leading-relaxed">
                                        {permissionInfo.audit_prerequisites.map((p, idx) => (
                                          <li key={idx}>{p}</li>
                                        ))}
                                      </ul>
                                    </div>
                                  )}

                                  {/* Rollback instructions */}
                                  {permissionInfo.rollback_command && (
                                    <div className="pt-2 border-t border-[#243140]/60 flex items-center justify-between gap-2 text-[10px]">
                                      <div className="truncate mr-2">
                                        <span className="text-[#64748B]">Rollback: </span>
                                        <code className="text-[#94A3B8] select-all break-all">{permissionInfo.rollback_command}</code>
                                      </div>
                                      <button
                                        type="button"
                                        onClick={() => handleCopyText(permissionInfo.rollback_command, 'rollback')}
                                        className="px-2 py-0.5 rounded bg-[#16202E] border border-[#243140] hover:border-[#324458] text-[9px] text-[#94A3B8] shrink-0 cursor-pointer transition-colors focus-visible:ring-1 focus-visible:ring-[#43D4F4]"
                                      >
                                        {copiedKey === 'rollback' ? 'Copied!' : 'Copy'}
                                      </button>
                                    </div>
                                  )}
                                </div>
                              )}
                            </div>
                          </div>
                        </div>
                      );
                    }

                    // For accessible/healthy channels: compact, horizontal card
                    return (
                      <div
                        key={ch.channel_name}
                        className="p-3 sm:p-3.5 rounded-xl border border-[#243140] bg-[#101722]/80"
                      >
                        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
                          <div className="space-y-1 min-w-0">
                            <div className="flex items-center gap-2 flex-wrap">
                              <CheckCircle2 className="w-3.5 h-3.5 text-[#71F0AB] shrink-0" />
                              <span className="font-semibold text-xs text-[#F8FAFC]">{ch.display_name}</span>
                              <span className="text-[10px] text-[#64748B]">({ch.channel_name})</span>
                            </div>
                            <div className="text-[11px] text-[#94A3B8] leading-relaxed line-clamp-2">{ch.description}</div>
                          </div>
                          <div className="flex flex-row sm:flex-col sm:items-end justify-between items-center gap-2 shrink-0 border-t sm:border-t-0 pt-2 sm:pt-0 border-[#243140]/60">
                            <div className="flex items-center gap-1.5">
                              {ch.event_ids && ch.event_ids.length > 0 && (
                                <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-[#16202E] border border-[#243140] text-[#94A3B8]">
                                  IDs: {ch.event_ids.join(', ')}
                                </span>
                              )}
                              <span className={`rounded px-1.5 py-0.5 text-[9px] uppercase font-bold shrink-0 ${health.badgeClass}`}>
                                {health.label}
                              </span>
                            </div>
                            <div className="text-[10px] text-[#64748B] flex items-center gap-3">
                              <span>Record: <strong className="text-[#E2E8F0]">{ch.last_record_id}</strong></span>
                              <span>Events: <strong className="text-[#E2E8F0]">{ch.events_collected}</strong></span>
                              <span>Last: <strong className="text-[#E2E8F0]">{ch.last_event_time ? new Date(ch.last_event_time).toLocaleTimeString() : 'None'}</strong></span>
                            </div>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>

            {/* Modal Actions Footer (Fixed, Non-Clipping, Never Overlapping) */}
            <div className="flex items-center justify-between border-t border-[#243140] px-4 py-3 sm:px-5 sm:py-3.5 bg-[#080B10] shrink-0">
              <div className="text-[10px] text-[#64748B] truncate mr-2">
                Last Polled: {collectorStatus.last_poll_timestamp ? new Date(collectorStatus.last_poll_timestamp).toLocaleTimeString() : 'Pending'}
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={handlePollCollectorNow}
                  disabled={isPollingCollector}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#43D4F4]/10 border border-[#43D4F4]/30 hover:bg-[#43D4F4]/20 text-[#43D4F4] text-xs font-semibold cursor-pointer transition-colors disabled:opacity-50 focus-visible:ring-1 focus-visible:ring-[#43D4F4] focus:outline-none"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${isPollingCollector ? 'animate-spin' : ''}`} />
                  <span>{isPollingCollector ? 'Polling...' : 'Poll Now'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setShowCollectorModal(false)}
                  className="px-4 py-1.5 rounded-lg bg-[#101722] border border-[#243140] hover:border-[#324458] text-[#E2E8F0] text-xs cursor-pointer transition-colors focus-visible:ring-1 focus-visible:ring-[#43D4F4] focus:outline-none"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>,
        document.body
      )}
    </header>
  );
};
