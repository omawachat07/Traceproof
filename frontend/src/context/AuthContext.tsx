import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import { api } from '../api/client';
import type { UserProfile, UserLoginRequest, UserRegisterRequest } from '../api/types';

interface AuthContextType {
  user: UserProfile | null;
  isAuthenticated: boolean;
  role: string;
  registrationEnabled: boolean;
  requiresPasswordChange: boolean;
  isLoading: boolean;
  login: (payload: UserLoginRequest) => Promise<UserProfile>;
  register: (payload: UserRegisterRequest) => Promise<void>;
  logout: () => Promise<void>;
  changePassword: (currentPassword: string, newPassword: string) => Promise<void>;
  refreshAuth: () => Promise<void>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [role, setRole] = useState<string>('public');
  const [registrationEnabled, setRegistrationEnabled] = useState<boolean>(true);
  const [requiresPasswordChange, setRequiresPasswordChange] = useState<boolean>(false);
  const [isLoading, setIsLoading] = useState<boolean>(true);

  const refreshAuth = useCallback(async () => {
    try {
      const res = await api.getAuthStatus();
      if (res.authenticated && res.user) {
        setUser(res.user);
        setRole(res.role || res.user.role);
        setRequiresPasswordChange(!!res.requires_password_change || !!res.user.requires_password_change);
      } else {
        setUser(null);
        setRole('public');
        setRequiresPasswordChange(false);
      }
      setRegistrationEnabled(res.registration_enabled);
    } catch {
      setUser(null);
      setRole('public');
      setRequiresPasswordChange(false);
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshAuth();
  }, [refreshAuth]);

  const login = async (payload: UserLoginRequest): Promise<UserProfile> => {
    const profile = await api.login(payload);
    setUser(profile);
    setRole(profile.role);
    setRequiresPasswordChange(!!profile.requires_password_change);
    return profile;
  };

  const register = async (payload: UserRegisterRequest) => {
    const profile = await api.register(payload);
    setUser(profile);
    setRole(profile.role);
  };

  const logout = async () => {
    try {
      await api.logout();
    } finally {
      setUser(null);
      setRole('public');
      setRequiresPasswordChange(false);
    }
  };

  const changePassword = async (currentPassword: string, newPassword: string) => {
    await api.changePassword({ current_password: currentPassword, new_password: newPassword });
    await refreshAuth();
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        isAuthenticated: !!user,
        role,
        registrationEnabled,
        requiresPasswordChange,
        isLoading,
        login,
        register,
        logout,
        changePassword,
        refreshAuth,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = (): AuthContextType => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
