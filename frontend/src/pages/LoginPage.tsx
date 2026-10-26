import React, { useState, useEffect } from 'react';
import { useAuth } from '../context/AuthContext';
import { api } from '../api/client';
import type { BootstrapStatusResponse } from '../api/types';
import { Shield, Lock, User, ArrowRight, AlertCircle, Eye, EyeOff, Key, CheckCircle2 } from 'lucide-react';

interface LoginPageProps {
  onSuccess: () => void;
  onNavigateToRegister?: () => void;
}

export const LoginPage: React.FC<LoginPageProps> = ({
  onSuccess,
  onNavigateToRegister,
}) => {
  const { login, changePassword, registrationEnabled, requiresPasswordChange } = useAuth();
  const [usernameOrEmail, setUsernameOrEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Bootstrap credentials status
  const [bootstrapStatus, setBootstrapStatus] = useState<BootstrapStatusResponse | null>(null);

  // Forced password change state
  const [isChangingPassword, setIsChangingPassword] = useState<boolean>(requiresPasswordChange);
  const [currentPasswordForChange, setCurrentPasswordForChange] = useState<string>('');
  const [newPassword, setNewPassword] = useState<string>('');
  const [confirmPassword, setConfirmPassword] = useState<string>('');
  const [showNewPassword, setShowNewPassword] = useState<boolean>(false);
  const [passwordChangeSuccess, setPasswordChangeSuccess] = useState<boolean>(false);

  useEffect(() => {
    let isMounted = true;
    api.getBootstrapStatus()
      .then((status) => {
        if (isMounted) setBootstrapStatus(status);
      })
      .catch((err) => {
        console.warn('Failed to query bootstrap status:', err);
      });
    return () => {
      isMounted = false;
    };
  }, []);

  useEffect(() => {
    if (requiresPasswordChange) {
      setIsChangingPassword(true);
    }
  }, [requiresPasswordChange]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!usernameOrEmail.trim() || !password) {
      setErrorMessage('Please enter both your username or email and password.');
      return;
    }

    setIsLoading(true);
    setErrorMessage(null);
    try {
      const profile = await login({
        username_or_email: usernameOrEmail.trim(),
        password,
      });

      if (profile.requires_password_change) {
        setCurrentPasswordForChange(password);
        setIsChangingPassword(true);
      } else {
        onSuccess();
      }
    } catch (err: any) {
      setErrorMessage(err.message || 'Authentication failed. Please check your credentials.');
    } finally {
      setIsLoading(false);
    }
  };

  const handlePasswordChangeSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newPassword || newPassword.length < 8) {
      setErrorMessage('New password must be at least 8 characters long.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setErrorMessage('New passwords do not match. Please verify and re-enter.');
      return;
    }

    setIsLoading(true);
    setErrorMessage(null);
    try {
      const effectiveCurrentPassword = currentPasswordForChange || password;
      await changePassword(effectiveCurrentPassword, newPassword);
      setPasswordChangeSuccess(true);
      // Clear bootstrap status in local state as well
      setBootstrapStatus({
        has_bootstrap: false,
        username: null,
        must_change: false,
      });
      setTimeout(() => {
        onSuccess();
      }, 800);
    } catch (err: any) {
      setErrorMessage(err.message || 'Failed to update password. Please check your current password.');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="flex min-h-[calc(100vh-8rem)] items-center justify-center p-4">
      <div className="w-full max-w-md rounded-xl border border-[#243140] bg-[#0C111A]/95 p-8 shadow-2xl backdrop-blur-xl">
        {/* Header Crest */}
        <div className="flex flex-col items-center text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-lg border border-[#243140] bg-[#101722]">
            <Shield className="h-6 w-6 text-[#43D4F4]" />
          </div>
          <h2 className="mt-4 text-xl font-bold tracking-tight text-[#F8FAFC] font-mono">
            TRACEPROOF SOC
          </h2>
          <p className="mt-1 text-xs text-[#94A3B8]">
            {isChangingPassword
              ? 'First-run setup: Set a permanent administrator password'
              : 'Local security operations & genuine operating-system telemetry'}
          </p>
        </div>

        {/* Error Alert */}
        {errorMessage && (
          <div className="mt-6 flex items-start gap-3 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">
            <AlertCircle className="h-4 w-4 shrink-0 text-rose-400 mt-0.5" />
            <div className="leading-relaxed">{errorMessage}</div>
          </div>
        )}

        {/* Success Alert */}
        {passwordChangeSuccess && (
          <div className="mt-6 flex items-start gap-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-300">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400 mt-0.5" />
            <div className="leading-relaxed">Password updated successfully. Launching TraceProof console...</div>
          </div>
        )}

        {/* FORCED FIRST-RUN PASSWORD CHANGE FORM */}
        {isChangingPassword ? (
          <form onSubmit={handlePasswordChangeSubmit} className="mt-6 space-y-4 font-mono">
            <div className="p-3 rounded-lg border border-[#43D4F4]/30 bg-[#43D4F4]/10 text-xs text-[#E2E8F0] space-y-1">
              <div className="font-semibold text-[#43D4F4] flex items-center gap-1.5">
                <Key className="w-3.5 h-3.5" />
                Permanent Password Required
              </div>
              <p className="text-[11px] text-[#94A3B8] leading-relaxed">
                You are currently authenticating with initial bootstrap credentials. Please choose a secure password (min 8 characters).
              </p>
            </div>

            <div>
              <label className="block text-[11px] font-medium uppercase text-[#94A3B8]">
                Current / Bootstrap Password
              </label>
              <div className="relative mt-1">
                <span className="pointer-events-none absolute inset-y-0 left-0 flex items-center pl-3 text-[#64748B]">
                  <Lock className="h-4 w-4" />
                </span>
                <input
                  type="password"
                  value={currentPasswordForChange || password}
                  onChange={(e) => setCurrentPasswordForChange(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full rounded-lg border border-[#243140] bg-[#101722] py-2.5 pl-10 pr-3 text-xs text-[#F8FAFC] placeholder-[#64748B] focus:border-[#43D4F4] focus:outline-none focus:ring-1 focus:ring-[#43D4F4]"
                  required
                />
              </div>
            </div>

            <div>
              <label className="block text-[11px] font-medium uppercase text-[#94A3B8]">
                New Password (min 8 chars)
              </label>
              <div className="relative mt-1">
                <span className="pointer-events-none absolute inset-y-0 left-0 flex items-center pl-3 text-[#64748B]">
                  <Key className="h-4 w-4" />
                </span>
                <input
                  type={showNewPassword ? 'text' : 'password'}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="Enter new strong password"
                  className="w-full rounded-lg border border-[#243140] bg-[#101722] py-2.5 pl-10 pr-10 text-xs text-[#F8FAFC] placeholder-[#64748B] focus:border-[#43D4F4] focus:outline-none focus:ring-1 focus:ring-[#43D4F4]"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowNewPassword(!showNewPassword)}
                  className="absolute inset-y-0 right-0 flex items-center pr-3 text-[#64748B] hover:text-[#94A3B8]"
                  tabIndex={-1}
                >
                  {showNewPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            <div>
              <label className="block text-[11px] font-medium uppercase text-[#94A3B8]">
                Confirm New Password
              </label>
              <div className="relative mt-1">
                <span className="pointer-events-none absolute inset-y-0 left-0 flex items-center pl-3 text-[#64748B]">
                  <Key className="h-4 w-4" />
                </span>
                <input
                  type={showNewPassword ? 'text' : 'password'}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter new password"
                  className="w-full rounded-lg border border-[#243140] bg-[#101722] py-2.5 pl-10 pr-3 text-xs text-[#F8FAFC] placeholder-[#64748B] focus:border-[#43D4F4] focus:outline-none focus:ring-1 focus:ring-[#43D4F4]"
                  required
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={isLoading || passwordChangeSuccess}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-[#71F0AB] py-2.5 text-xs font-mono font-semibold text-[#080B10] transition-colors hover:bg-[#5CE097] focus:outline-none focus:ring-2 focus:ring-[#71F0AB] focus:ring-offset-2 focus:ring-offset-[#080B10] disabled:opacity-50 cursor-pointer"
            >
              {isLoading ? (
                <span className="flex items-center gap-2">
                  <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-[#080B10] border-t-transparent" />
                  Updating Credentials...
                </span>
              ) : (
                <>
                  <span>Save Password & Launch Platform</span>
                  <ArrowRight className="h-4 w-4" />
                </>
              )}
            </button>
          </form>
        ) : (
          /* STANDARD SIGN IN FORM */
          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            <div>
              <label className="block text-xs font-mono font-medium uppercase text-[#94A3B8]">
                Username or Email
              </label>
              <div className="relative mt-1">
                <span className="pointer-events-none absolute inset-y-0 left-0 flex items-center pl-3 text-[#64748B]">
                  <User className="h-4 w-4" />
                </span>
                <input
                  type="text"
                  autoComplete="username"
                  value={usernameOrEmail}
                  onChange={(e) => setUsernameOrEmail(e.target.value)}
                  placeholder="admin or analyst"
                  className="w-full rounded-lg border border-[#243140] bg-[#101722] py-2.5 pl-10 pr-3 text-xs text-[#F8FAFC] placeholder-[#64748B] focus:border-[#43D4F4] focus:outline-none focus:ring-1 focus:ring-[#43D4F4]"
                  required
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-mono font-medium uppercase text-[#94A3B8]">
                Password
              </label>
              <div className="relative mt-1">
                <span className="pointer-events-none absolute inset-y-0 left-0 flex items-center pl-3 text-[#64748B]">
                  <Lock className="h-4 w-4" />
                </span>
                <input
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full rounded-lg border border-[#243140] bg-[#101722] py-2.5 pl-10 pr-10 text-xs text-[#F8FAFC] placeholder-[#64748B] focus:border-[#43D4F4] focus:outline-none focus:ring-1 focus:ring-[#43D4F4]"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute inset-y-0 right-0 flex items-center pr-3 text-[#64748B] hover:text-[#94A3B8]"
                  tabIndex={-1}
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={isLoading}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-[#43D4F4] py-2.5 text-xs font-mono font-semibold text-[#080B10] transition-colors hover:bg-[#32B8D6] focus:outline-none focus:ring-2 focus:ring-[#43D4F4] focus:ring-offset-2 focus:ring-offset-[#080B10] disabled:opacity-50 cursor-pointer"
            >
              {isLoading ? (
                <span className="flex items-center gap-2">
                  <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-[#080B10] border-t-transparent" />
                  Authenticating...
                </span>
              ) : (
                <>
                  <span>Sign In to Platform</span>
                  <ArrowRight className="h-4 w-4" />
                </>
              )}
            </button>
          </form>
        )}

        {/* DEFAULT ACCESS CARD */}
        {!isChangingPassword && (
          <div className="mt-5 rounded-lg border border-[#43D4F4]/20 bg-[#101722]/90 p-3.5 text-xs font-mono space-y-2">
            <div className="flex items-center justify-between text-[11px] text-[#43D4F4]">
              <span className="flex items-center gap-1.5 font-semibold">
                <Key className="w-3.5 h-3.5 text-[#43D4F4]" />
                <span>Default Access Credentials</span>
              </span>
              <span className="text-[10px] px-1.5 py-0.5 rounded bg-[#43D4F4]/10 border border-[#43D4F4]/30 text-[#43D4F4]">
                Default Access
              </span>
            </div>
            <div className="space-y-1 text-xs">
              <div className="flex items-center justify-between bg-[#080B10] px-2.5 py-1.5 rounded border border-[#243140]">
                <span className="text-[#94A3B8]">Username:</span>
                <span className="text-[#F8FAFC] font-semibold select-all">user</span>
              </div>
              <div className="flex items-center justify-between bg-[#080B10] px-2.5 py-1.5 rounded border border-[#243140]">
                <span className="text-[#94A3B8]">Password:</span>
                <span className="text-[#71F0AB] font-semibold select-all tracking-wider">user1234</span>
              </div>
            </div>
            <button
              type="button"
              onClick={() => {
                setUsernameOrEmail('user');
                setPassword('user1234');
              }}
              className="w-full text-center text-[11px] text-[#43D4F4] hover:text-[#71F0AB] hover:underline pt-1 cursor-pointer transition-colors"
            >
              Fill default credentials &rarr;
            </button>
          </div>
        )}

        {/* NON-SENSITIVE USERNAME HINT: DISPLAYED ONLY ON FIRST RUN IF BOOTSTRAP IS ACTIVE */}
        {bootstrapStatus && bootstrapStatus.has_bootstrap && !isChangingPassword && (
          <div className="mt-3 rounded-lg border border-[#243140] bg-[#101722]/80 p-3 text-xs text-[#94A3B8] font-mono flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-[11px]">
              <Shield className="w-3.5 h-3.5 text-[#43D4F4]" />
              <span>Administrator Username:</span>
            </span>
            <span className="text-[#F8FAFC] font-semibold text-[11px] bg-[#16202E] px-2 py-0.5 rounded border border-[#243140]">
              {bootstrapStatus.username || 'admin'}
            </span>
          </div>
        )}

        {/* Footer Navigation */}
        {registrationEnabled && onNavigateToRegister && !isChangingPassword && (
          <div className="mt-6 flex flex-col items-center gap-3 border-t border-[#243140] pt-5 text-center text-xs">
            <div className="text-[#94A3B8]">
              Don't have an analyst account?{' '}
              <button
                onClick={onNavigateToRegister}
                className="font-medium text-[#43D4F4] hover:underline cursor-pointer"
              >
                Create Account
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
