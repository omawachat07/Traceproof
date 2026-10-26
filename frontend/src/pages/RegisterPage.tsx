import React, { useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { Shield, Lock, User, Mail, ArrowRight, AlertCircle, CheckCircle2 } from 'lucide-react';

interface RegisterPageProps {
  onSuccess: () => void;
  onNavigateToLogin: () => void;
  onNavigateToDemo: () => void;
}

export const RegisterPage: React.FC<RegisterPageProps> = ({
  onSuccess,
  onNavigateToLogin,
  onNavigateToDemo,
}) => {
  const { register, registrationEnabled } = useAuth();
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  if (!registrationEnabled) {
    return (
      <div className="flex min-h-[calc(100vh-8rem)] items-center justify-center p-4">
        <div className="w-full max-w-md rounded-xl border border-[#243140] bg-[#0C111A]/95 p-8 text-center shadow-2xl backdrop-blur-xl">
          <div className="flex h-12 w-12 items-center justify-center rounded-lg border border-[#243140] bg-[#101722] mx-auto">
            <Shield className="h-6 w-6 text-amber-400" />
          </div>
          <h2 className="mt-4 text-lg font-bold text-[#F8FAFC] font-mono">
            REGISTRATION RESTRICTED
          </h2>
          <p className="mt-2 text-xs text-[#94A3B8] leading-relaxed">
            Public analyst registration is currently disabled by administrative security policy. Please contact your SOC lead or sign in with an existing credential.
          </p>
          <div className="mt-6 flex flex-col gap-2">
            <button
              onClick={onNavigateToLogin}
              className="w-full rounded-lg bg-[#43D4F4] py-2 text-xs font-mono font-semibold text-[#080B10] hover:bg-[#32B8D6] cursor-pointer"
            >
              Return to Sign In
            </button>
            <button
              onClick={onNavigateToDemo}
              className="w-full rounded-lg border border-[#243140] bg-[#101722] py-2 text-xs font-mono text-[#71F0AB] hover:bg-[#151E2B] cursor-pointer"
            >
              Continue in Public Demo
            </button>
          </div>
        </div>
      </div>
    );
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (password.length < 8) {
      setErrorMessage('Password must be at least 8 characters long.');
      return;
    }
    if (password !== confirmPassword) {
      setErrorMessage('Passwords do not match. Please verify.');
      return;
    }

    setIsLoading(true);
    setErrorMessage(null);
    try {
      await register({
        username: username.trim(),
        email: email.trim(),
        password,
        display_name: displayName.trim() || undefined,
      });
      onSuccess();
    } catch (err: any) {
      setErrorMessage(err.message || 'Registration failed. Please check the provided information.');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="flex min-h-[calc(100vh-8rem)] items-center justify-center p-4">
      <div className="w-full max-w-md rounded-xl border border-[#243140] bg-[#0C111A]/95 p-8 shadow-2xl backdrop-blur-xl">
        {/* Header */}
        <div className="flex flex-col items-center text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-lg border border-[#243140] bg-[#101722]">
            <Shield className="h-6 w-6 text-[#71F0AB]" />
          </div>
          <h2 className="mt-4 text-xl font-bold tracking-tight text-[#F8FAFC] font-mono">
            CREATE ANALYST ACCOUNT
          </h2>
          <p className="mt-1 text-xs text-[#94A3B8]">
            Enables active case escalation, note logging, and alert management
          </p>
        </div>

        {/* Security Policy Badge */}
        <div className="mt-5 flex items-center gap-2 rounded-lg border border-[#243140] bg-[#101722]/80 p-2.5 text-[11px] font-mono text-[#94A3B8]">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-[#71F0AB]" />
          <span>Assigned Least-Privilege Role: <strong className="text-[#43D4F4]">SOC Analyst</strong></span>
        </div>

        {/* Error Alert */}
        {errorMessage && (
          <div className="mt-4 flex items-start gap-3 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">
            <AlertCircle className="h-4 w-4 shrink-0 text-rose-400 mt-0.5" />
            <div className="leading-relaxed">{errorMessage}</div>
          </div>
        )}

        {/* Form */}
        <form onSubmit={handleSubmit} className="mt-5 space-y-3.5">
          <div>
            <label className="block text-xs font-mono font-medium uppercase text-[#94A3B8]">
              Username
            </label>
            <div className="relative mt-1">
              <span className="pointer-events-none absolute inset-y-0 left-0 flex items-center pl-3 text-[#64748B]">
                <User className="h-4 w-4" />
              </span>
              <input
                type="text"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="analyst_handle"
                className="w-full rounded-lg border border-[#243140] bg-[#101722] py-2 pl-10 pr-3 text-xs text-[#F8FAFC] placeholder-[#64748B] focus:border-[#71F0AB] focus:outline-none focus:ring-1 focus:ring-[#71F0AB]"
                required
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-mono font-medium uppercase text-[#94A3B8]">
              Email Address
            </label>
            <div className="relative mt-1">
              <span className="pointer-events-none absolute inset-y-0 left-0 flex items-center pl-3 text-[#64748B]">
                <Mail className="h-4 w-4" />
              </span>
              <input
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="investigator@domain.com"
                className="w-full rounded-lg border border-[#243140] bg-[#101722] py-2 pl-10 pr-3 text-xs text-[#F8FAFC] placeholder-[#64748B] focus:border-[#71F0AB] focus:outline-none focus:ring-1 focus:ring-[#71F0AB]"
                required
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-mono font-medium uppercase text-[#94A3B8]">
              Display Name (Optional)
            </label>
            <div className="mt-1">
              <input
                type="text"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="e.g. Alex Vance, SOC Triage"
                className="w-full rounded-lg border border-[#243140] bg-[#101722] py-2 px-3 text-xs text-[#F8FAFC] placeholder-[#64748B] focus:border-[#71F0AB] focus:outline-none focus:ring-1 focus:ring-[#71F0AB]"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-mono font-medium uppercase text-[#94A3B8]">
              Password (min. 8 characters)
            </label>
            <div className="relative mt-1">
              <span className="pointer-events-none absolute inset-y-0 left-0 flex items-center pl-3 text-[#64748B]">
                <Lock className="h-4 w-4" />
              </span>
              <input
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full rounded-lg border border-[#243140] bg-[#101722] py-2 pl-10 pr-3 text-xs text-[#F8FAFC] placeholder-[#64748B] focus:border-[#71F0AB] focus:outline-none focus:ring-1 focus:ring-[#71F0AB]"
                required
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-mono font-medium uppercase text-[#94A3B8]">
              Confirm Password
            </label>
            <div className="relative mt-1">
              <span className="pointer-events-none absolute inset-y-0 left-0 flex items-center pl-3 text-[#64748B]">
                <Lock className="h-4 w-4" />
              </span>
              <input
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full rounded-lg border border-[#243140] bg-[#101722] py-2 pl-10 pr-3 text-xs text-[#F8FAFC] placeholder-[#64748B] focus:border-[#71F0AB] focus:outline-none focus:ring-1 focus:ring-[#71F0AB]"
                required
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={isLoading}
            className="mt-2 flex w-full items-center justify-center gap-2 rounded-lg bg-[#71F0AB] py-2.5 text-xs font-mono font-semibold text-[#080B10] transition-colors hover:bg-[#5ED895] focus:outline-none focus:ring-2 focus:ring-[#71F0AB] focus:ring-offset-2 focus:ring-offset-[#080B10] disabled:opacity-50 cursor-pointer"
          >
            {isLoading ? (
              <span className="flex items-center gap-2">
                <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-[#080B10] border-t-transparent" />
                Registering Account...
              </span>
            ) : (
              <>
                <span>Complete Registration</span>
                <ArrowRight className="h-4 w-4" />
              </>
            )}
          </button>
        </form>

        {/* Footer Navigation */}
        <div className="mt-5 flex flex-col items-center gap-2 border-t border-[#243140] pt-4 text-center text-xs">
          <div className="text-[#94A3B8]">
            Already have an account?{' '}
            <button
              onClick={onNavigateToLogin}
              className="font-medium text-[#43D4F4] hover:underline cursor-pointer"
            >
              Sign In
            </button>
          </div>
          <div className="text-[#64748B]">
            <button
              onClick={onNavigateToDemo}
              className="text-[#71F0AB] hover:underline cursor-pointer font-mono"
            >
              Explore Public Demo (Read-Only)
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
