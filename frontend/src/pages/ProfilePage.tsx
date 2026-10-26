import React, { useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { api } from '../api/client';
import {
  User,
  Mail,
  Shield,
  Key,
  Calendar,
  LogOut,
  Save,
  CheckCircle2,
  AlertCircle,
  Hash,
} from 'lucide-react';

interface ProfilePageProps {
  onShowToast: (message: string, type?: 'success' | 'error' | 'info') => void;
  onLoggedOut: () => void;
}

export const ProfilePage: React.FC<ProfilePageProps> = ({ onShowToast, onLoggedOut }) => {
  const { user, refreshAuth, logout } = useAuth();

  // Profile Edit State
  const [displayName, setDisplayName] = useState(user?.display_name || '');
  const [email, setEmail] = useState(user?.email || '');
  const [isUpdatingProfile, setIsUpdatingProfile] = useState(false);
  const [profileMessage, setProfileMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  // Password Change State
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [isChangingPassword, setIsChangingPassword] = useState(false);
  const [passwordMessage, setPasswordMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  if (!user) {
    return (
      <div className="flex min-h-[50vh] items-center justify-center p-6 text-center font-mono">
        <div className="rounded-xl border border-[#243140] bg-[#101722] p-8 max-w-md">
          <Shield className="h-8 w-8 text-[#64748B] mx-auto mb-3" />
          <h3 className="text-sm font-semibold text-[#F8FAFC]">GUEST / PUBLIC DEMO SESSION</h3>
          <p className="text-xs text-[#94A3B8] mt-2">
            You are currently exploring TraceProof in public read-only demonstration mode. Sign in to view and manage your operator account.
          </p>
        </div>
      </div>
    );
  }

  const handleUpdateProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsUpdatingProfile(true);
    setProfileMessage(null);
    try {
      await api.updateProfile({
        display_name: displayName.trim(),
        email: email.trim(),
      });
      await refreshAuth();
      setProfileMessage({ type: 'success', text: 'Profile information updated successfully.' });
      onShowToast('Profile updated', 'success');
    } catch (err: any) {
      setProfileMessage({ type: 'error', text: err.message || 'Failed to update profile.' });
      onShowToast(err.message || 'Profile update failed', 'error');
    } finally {
      setIsUpdatingProfile(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (newPassword.length < 8) {
      setPasswordMessage({ type: 'error', text: 'New password must be at least 8 characters long.' });
      return;
    }
    if (newPassword !== confirmPassword) {
      setPasswordMessage({ type: 'error', text: 'New passwords do not match. Please verify.' });
      return;
    }

    setIsChangingPassword(true);
    setPasswordMessage(null);
    try {
      const res = await api.changePassword({
        current_password: currentPassword,
        new_password: newPassword,
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setPasswordMessage({ type: 'success', text: res.message || 'Password changed successfully.' });
      onShowToast('Password updated', 'success');
    } catch (err: any) {
      setPasswordMessage({ type: 'error', text: err.message || 'Password change failed.' });
      onShowToast(err.message || 'Password update failed', 'error');
    } finally {
      setIsChangingPassword(false);
    }
  };

  const handleSignOut = async () => {
    try {
      await logout();
      onShowToast('Signed out successfully', 'info');
      onLoggedOut();
    } catch (err: any) {
      onShowToast(err.message || 'Sign out failed', 'error');
    }
  };

  return (
    <div className="mx-auto max-w-4xl space-y-6 p-4 sm:p-6 select-none font-sans">
      {/* Top Profile Card */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 rounded-xl border border-[#243140] bg-[#0C111A]/95 p-6 backdrop-blur-xl">
        <div className="flex items-center gap-4">
          <div className="flex h-14 w-14 items-center justify-center rounded-xl border border-[#243140] bg-[#101722] text-xl font-bold font-mono text-[#43D4F4]">
            {user.username.substring(0, 2).toUpperCase()}
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-base font-bold text-[#F8FAFC] font-mono">{user.display_name}</h2>
              <span
                className={`rounded px-2 py-0.5 text-[10px] font-mono font-semibold uppercase border ${
                  user.role === 'admin'
                    ? 'border-purple-500/40 bg-purple-500/15 text-purple-400'
                    : 'border-[#43D4F4]/40 bg-[#43D4F4]/15 text-[#43D4F4]'
                }`}
              >
                {user.role}
              </span>
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-4 text-xs font-mono text-[#94A3B8]">
              <span className="flex items-center gap-1.5">
                <User className="h-3.5 w-3.5 text-[#64748B]" />
                @{user.username}
              </span>
              <span className="flex items-center gap-1.5">
                <Mail className="h-3.5 w-3.5 text-[#64748B]" />
                {user.email}
              </span>
              <span className="flex items-center gap-1.5">
                <Calendar className="h-3.5 w-3.5 text-[#64748B]" />
                Member since {new Date(user.created_at).toLocaleDateString()}
              </span>
            </div>
          </div>
        </div>

        <button
          onClick={handleSignOut}
          className="flex items-center justify-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-2 text-xs font-mono font-medium text-rose-300 transition-colors hover:bg-rose-500/20 cursor-pointer self-start sm:self-center"
        >
          <LogOut className="h-4 w-4" />
          <span>Sign Out</span>
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Profile Information Edit Form */}
        <div className="rounded-xl border border-[#243140] bg-[#0C111A]/95 p-6 backdrop-blur-xl">
          <div className="flex items-center gap-2 border-b border-[#243140] pb-3">
            <User className="h-4 w-4 text-[#43D4F4]" />
            <h3 className="text-xs font-mono font-semibold uppercase tracking-wider text-[#F8FAFC]">
              Account Profile
            </h3>
          </div>

          {profileMessage && (
            <div
              className={`mt-4 flex items-center gap-2 rounded-lg p-3 text-xs ${
                profileMessage.type === 'success'
                  ? 'border border-[#71F0AB]/30 bg-[#71F0AB]/10 text-[#71F0AB]'
                  : 'border border-rose-500/30 bg-rose-500/10 text-rose-300'
              }`}
            >
              {profileMessage.type === 'success' ? (
                <CheckCircle2 className="h-4 w-4 shrink-0" />
              ) : (
                <AlertCircle className="h-4 w-4 shrink-0" />
              )}
              <span>{profileMessage.text}</span>
            </div>
          )}

          <form onSubmit={handleUpdateProfile} className="mt-4 space-y-4">
            <div>
              <label className="block text-xs font-mono text-[#94A3B8]">Account ID (Immutable)</label>
              <div className="mt-1 flex items-center gap-2 rounded-lg border border-[#243140] bg-[#101722]/50 px-3 py-2 text-xs font-mono text-[#64748B]">
                <Hash className="h-3.5 w-3.5" />
                <span className="truncate">{user.user_id}</span>
              </div>
            </div>

            <div>
              <label className="block text-xs font-mono text-[#94A3B8]">Assigned Role (Server Enforced)</label>
              <div className="mt-1 flex items-center gap-2 rounded-lg border border-[#243140] bg-[#101722]/50 px-3 py-2 text-xs font-mono text-[#94A3B8]">
                <Shield className="h-3.5 w-3.5 text-[#43D4F4]" />
                <span className="capitalize">{user.role} Privilege Tier</span>
              </div>
            </div>

            <div>
              <label className="block text-xs font-mono text-[#94A3B8]">Display Name</label>
              <input
                type="text"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                className="mt-1 w-full rounded-lg border border-[#243140] bg-[#101722] px-3 py-2 text-xs text-[#F8FAFC] focus:border-[#43D4F4] focus:outline-none"
                required
              />
            </div>

            <div>
              <label className="block text-xs font-mono text-[#94A3B8]">Email Address</label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="mt-1 w-full rounded-lg border border-[#243140] bg-[#101722] px-3 py-2 text-xs text-[#F8FAFC] focus:border-[#43D4F4] focus:outline-none"
                required
              />
            </div>

            <button
              type="submit"
              disabled={isUpdatingProfile}
              className="flex items-center gap-2 rounded-lg bg-[#43D4F4] px-4 py-2 text-xs font-mono font-semibold text-[#080B10] hover:bg-[#32B8D6] disabled:opacity-50 cursor-pointer"
            >
              <Save className="h-3.5 w-3.5" />
              <span>{isUpdatingProfile ? 'Saving...' : 'Save Profile Changes'}</span>
            </button>
          </form>
        </div>

        {/* Security & Password Form */}
        <div className="rounded-xl border border-[#243140] bg-[#0C111A]/95 p-6 backdrop-blur-xl">
          <div className="flex items-center gap-2 border-b border-[#243140] pb-3">
            <Key className="h-4 w-4 text-[#71F0AB]" />
            <h3 className="text-xs font-mono font-semibold uppercase tracking-wider text-[#F8FAFC]">
              Change Password
            </h3>
          </div>

          {passwordMessage && (
            <div
              className={`mt-4 flex items-center gap-2 rounded-lg p-3 text-xs ${
                passwordMessage.type === 'success'
                  ? 'border border-[#71F0AB]/30 bg-[#71F0AB]/10 text-[#71F0AB]'
                  : 'border border-rose-500/30 bg-rose-500/10 text-rose-300'
              }`}
            >
              {passwordMessage.type === 'success' ? (
                <CheckCircle2 className="h-4 w-4 shrink-0" />
              ) : (
                <AlertCircle className="h-4 w-4 shrink-0" />
              )}
              <span>{passwordMessage.text}</span>
            </div>
          )}

          <form onSubmit={handleChangePassword} className="mt-4 space-y-4">
            <div>
              <label className="block text-xs font-mono text-[#94A3B8]">Current Password</label>
              <input
                type="password"
                autoComplete="current-password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                placeholder="••••••••••••"
                className="mt-1 w-full rounded-lg border border-[#243140] bg-[#101722] px-3 py-2 text-xs text-[#F8FAFC] focus:border-[#71F0AB] focus:outline-none"
                required
              />
            </div>

            <div>
              <label className="block text-xs font-mono text-[#94A3B8]">New Password (min. 8 characters)</label>
              <input
                type="password"
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="••••••••••••"
                className="mt-1 w-full rounded-lg border border-[#243140] bg-[#101722] px-3 py-2 text-xs text-[#F8FAFC] focus:border-[#71F0AB] focus:outline-none"
                required
              />
            </div>

            <div>
              <label className="block text-xs font-mono text-[#94A3B8]">Confirm New Password</label>
              <input
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="••••••••••••"
                className="mt-1 w-full rounded-lg border border-[#243140] bg-[#101722] px-3 py-2 text-xs text-[#F8FAFC] focus:border-[#71F0AB] focus:outline-none"
                required
              />
            </div>

            <p className="text-[11px] font-mono text-[#64748B]">
              Changing your password immediately invalidates all other active login sessions.
            </p>

            <button
              type="submit"
              disabled={isChangingPassword}
              className="flex items-center gap-2 rounded-lg bg-[#71F0AB] px-4 py-2 text-xs font-mono font-semibold text-[#080B10] hover:bg-[#5ED895] disabled:opacity-50 cursor-pointer"
            >
              <Key className="h-3.5 w-3.5" />
              <span>{isChangingPassword ? 'Updating...' : 'Update Password'}</span>
            </button>
          </form>
        </div>
      </div>
    </div>
  );
};
