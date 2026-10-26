import React, { useState, useEffect, useCallback } from 'react';
import { useAuth } from '../context/AuthContext';
import { api } from '../api/client';
import type { SessionItem } from '../api/types';
import {
  Sliders,
  Shield,
  Activity,
  Laptop,
  Trash2,
  LogOut,
  RefreshCw,
  Eye,
  CheckCircle2,
  Lock,
} from 'lucide-react';

interface SettingsPageProps {
  onShowToast: (message: string, type?: 'success' | 'error' | 'info') => void;
  onNavigateToProfile: () => void;
  onNavigateToLogin: () => void;
  onLoggedOut: () => void;
}

export const SettingsPage: React.FC<SettingsPageProps> = ({
  onShowToast,
  onNavigateToProfile,
  onNavigateToLogin,
  onLoggedOut,
}) => {
  const { isAuthenticated, logout } = useAuth();

  // Appearance & Accessibility Preferences
  const [reducedMotion, setReducedMotion] = useState<boolean>(() => {
    return localStorage.getItem('traceproof_reduced_motion') === 'true';
  });

  const [highContrast, setHighContrast] = useState<boolean>(() => {
    return localStorage.getItem('traceproof_high_contrast') === 'true';
  });

  // Sessions State
  const [sessions, setSessions] = useState<SessionItem[]>([]);
  const [isLoadingSessions, setIsLoadingSessions] = useState<boolean>(false);
  const [revokingId, setRevokingId] = useState<string | null>(null);

  const toggleReducedMotion = () => {
    const next = !reducedMotion;
    setReducedMotion(next);
    localStorage.setItem('traceproof_reduced_motion', next ? 'true' : 'false');
    onShowToast(
      next ? 'Reduced motion enabled (fluid paused)' : 'Fluid dynamics enabled',
      'info'
    );
    // Reload fluid component state by triggering storage event
    window.dispatchEvent(new Event('storage'));
  };

  const toggleHighContrast = () => {
    const next = !highContrast;
    setHighContrast(next);
    localStorage.setItem('traceproof_high_contrast', next ? 'true' : 'false');
    onShowToast(
      next ? 'High contrast telemetry borders enabled' : 'Default dark contrast restored',
      'info'
    );
  };

  const fetchSessions = useCallback(async () => {
    if (!isAuthenticated) return;
    setIsLoadingSessions(true);
    try {
      const data = await api.listSessions();
      setSessions(data);
    } catch (err: any) {
      console.error('Failed to load active sessions:', err);
    } finally {
      setIsLoadingSessions(false);
    }
  }, [isAuthenticated]);

  useEffect(() => {
    if (isAuthenticated) {
      fetchSessions();
    }
  }, [isAuthenticated, fetchSessions]);

  const handleRevokeSession = async (sessionId: string) => {
    setRevokingId(sessionId);
    try {
      await api.revokeSession(sessionId);
      onShowToast('Session revoked successfully', 'success');
      await fetchSessions();
    } catch (err: any) {
      onShowToast(err.message || 'Failed to revoke session', 'error');
    } finally {
      setRevokingId(null);
    }
  };

  const handleSignOut = async () => {
    try {
      await logout();
      onShowToast('Signed out of platform', 'info');
      onLoggedOut();
    } catch (err: any) {
      onShowToast(err.message || 'Sign out failed', 'error');
    }
  };

  return (
    <div className="mx-auto max-w-4xl space-y-6 p-4 sm:p-6 select-none font-sans">
      {/* Settings Header */}
      <div className="flex items-center justify-between rounded-xl border border-[#243140] bg-[#0C111A]/95 p-6 backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-[#243140] bg-[#101722]">
            <Sliders className="h-5 w-5 text-[#43D4F4]" />
          </div>
          <div>
            <h2 className="text-base font-bold text-[#F8FAFC] font-mono">SYSTEM SETTINGS</h2>
            <p className="text-xs text-[#94A3B8]">
              Manage presentation preferences, accessibility, and active authentication sessions
            </p>
          </div>
        </div>

        {isAuthenticated && (
          <button
            onClick={handleSignOut}
            className="flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3.5 py-1.5 text-xs font-mono font-medium text-rose-300 hover:bg-rose-500/20 cursor-pointer"
          >
            <LogOut className="h-3.5 w-3.5" />
            <span>Sign Out</span>
          </button>
        )}
      </div>

      {/* Presentation & Accessibility Preferences */}
      <div className="rounded-xl border border-[#243140] bg-[#0C111A]/95 p-6 backdrop-blur-xl">
        <div className="flex items-center gap-2 border-b border-[#243140] pb-3">
          <Eye className="h-4 w-4 text-[#43D4F4]" />
          <h3 className="text-xs font-mono font-semibold uppercase tracking-wider text-[#F8FAFC]">
            Display & Accessibility
          </h3>
        </div>

        <div className="mt-4 space-y-4">
          {/* Reduced Motion Toggle */}
          <div className="flex items-center justify-between rounded-lg border border-[#243140] bg-[#101722]/50 p-4">
            <div>
              <div className="text-xs font-medium text-[#F8FAFC] font-mono">
                Reduced Motion / Fluid Dynamics
              </div>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                Pause the interactive WebGL2 GPU cyber fluid simulation. Complies with system{' '}
                <code className="text-[#43D4F4]">prefers-reduced-motion</code> standards.
              </p>
            </div>
            <button
              onClick={toggleReducedMotion}
              className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none ${
                reducedMotion ? 'bg-[#43D4F4]' : 'bg-[#243140]'
              }`}
            >
              <span
                className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-[#080B10] shadow ring-0 transition duration-200 ease-in-out ${
                  reducedMotion ? 'translate-x-5' : 'translate-x-0'
                }`}
              />
            </button>
          </div>

          {/* High Contrast Borders Toggle */}
          <div className="flex items-center justify-between rounded-lg border border-[#243140] bg-[#101722]/50 p-4">
            <div>
              <div className="text-xs font-medium text-[#F8FAFC] font-mono">
                High-Contrast Telemetry Borders
              </div>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                Elevate panel boundary visibility for critical SOC operations in bright environments.
              </p>
            </div>
            <button
              onClick={toggleHighContrast}
              className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none ${
                highContrast ? 'bg-[#71F0AB]' : 'bg-[#243140]'
              }`}
            >
              <span
                className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-[#080B10] shadow ring-0 transition duration-200 ease-in-out ${
                  highContrast ? 'translate-x-5' : 'translate-x-0'
                }`}
              />
            </button>
          </div>
        </div>
      </div>

      {/* Active Sessions & Security Section */}
      <div className="rounded-xl border border-[#243140] bg-[#0C111A]/95 p-6 backdrop-blur-xl">
        <div className="flex items-center justify-between border-b border-[#243140] pb-3">
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-[#71F0AB]" />
            <h3 className="text-xs font-mono font-semibold uppercase tracking-wider text-[#F8FAFC]">
              Session & Account Security
            </h3>
          </div>
          {isAuthenticated && (
            <button
              onClick={fetchSessions}
              disabled={isLoadingSessions}
              className="flex items-center gap-1.5 text-xs font-mono text-[#64748B] hover:text-[#94A3B8] cursor-pointer"
            >
              <RefreshCw className={`h-3 w-3 ${isLoadingSessions ? 'animate-spin text-[#43D4F4]' : ''}`} />
              <span>Refresh Sessions</span>
            </button>
          )}
        </div>

        {isAuthenticated ? (
          <div className="mt-4 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-lg border border-[#243140] bg-[#101722]/50 p-4">
              <div>
                <div className="text-xs font-mono font-medium text-[#F8FAFC]">Credential Security</div>
                <p className="mt-0.5 text-xs text-[#94A3B8]">
                  Password and contact email updates are managed on your account profile page.
                </p>
              </div>
              <button
                onClick={onNavigateToProfile}
                className="flex items-center gap-2 rounded-lg border border-[#243140] bg-[#101722] px-3 py-1.5 text-xs font-mono text-[#43D4F4] hover:bg-[#151E2B] cursor-pointer self-start sm:self-auto"
              >
                <Lock className="h-3.5 w-3.5" />
                <span>Manage in Profile</span>
              </button>
            </div>

            {/* Active Sessions List */}
            <div>
              <div className="text-xs font-mono uppercase text-[#94A3B8] mb-2">
                Active Server Sessions ({sessions.length})
              </div>
              {sessions.length === 0 ? (
                <div className="text-xs font-mono text-[#64748B] p-4 text-center border border-[#243140] rounded-lg">
                  {isLoadingSessions ? 'Loading active sessions...' : 'No active sessions found.'}
                </div>
              ) : (
                <div className="space-y-2">
                  {sessions.map((sess) => (
                    <div
                      key={sess.session_id}
                      className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-lg border border-[#243140] bg-[#101722] p-3 text-xs font-mono"
                    >
                      <div className="flex items-start gap-3">
                        <Laptop className="h-4 w-4 text-[#64748B] mt-0.5" />
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="text-[#F8FAFC] font-semibold">
                              Session {sess.session_id.substring(0, 8)}...
                            </span>
                            {sess.is_current && (
                              <span className="flex items-center gap-1 rounded bg-[#71F0AB]/15 border border-[#71F0AB]/30 px-1.5 py-0.2 text-[10px] text-[#71F0AB]">
                                <CheckCircle2 className="h-3 w-3" />
                                Current Device
                              </span>
                            )}
                          </div>
                          <div className="mt-1 text-[11px] text-[#64748B]">
                            IP: {sess.ip_address || '127.0.0.1'} • Last active:{' '}
                            {new Date(sess.last_activity_at).toLocaleTimeString([], {
                              hour: '2-digit',
                              minute: '2-digit',
                            })}
                          </div>
                        </div>
                      </div>

                      {!sess.is_current && (
                        <button
                          onClick={() => handleRevokeSession(sess.session_id)}
                          disabled={revokingId === sess.session_id}
                          className="flex items-center gap-1.5 rounded border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-[11px] text-rose-300 hover:bg-rose-500/20 disabled:opacity-50 cursor-pointer self-start sm:self-auto"
                        >
                          <Trash2 className="h-3 w-3" />
                          <span>{revokingId === sess.session_id ? 'Revoking...' : 'Revoke'}</span>
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : (
          <div className="mt-4 rounded-lg border border-[#243140] bg-[#101722]/50 p-4 text-center">
            <Activity className="h-6 w-6 text-[#43D4F4] mx-auto mb-2" />
            <div className="text-xs font-mono font-medium text-[#F8FAFC]">
              PUBLIC DEMONSTRATION MODE ACTIVE
            </div>
            <p className="mt-1 text-xs text-[#94A3B8] max-w-md mx-auto">
              You are currently unauthenticated. All telemetry, alerts, and cases shown in the interface are synthetic and isolated. Sign in to access live session management and operational controls.
            </p>
            <div className="mt-4 flex items-center justify-center gap-3">
              <button
                onClick={onNavigateToLogin}
                className="rounded-lg bg-[#43D4F4] px-4 py-1.5 text-xs font-mono font-semibold text-[#080B10] hover:bg-[#32B8D6] cursor-pointer"
              >
                Sign In to Platform
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
