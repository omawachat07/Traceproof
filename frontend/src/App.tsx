import { useState, useEffect, useCallback } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import { AppShell } from './components/layout/AppShell';
import type { NavRoute } from './components/layout/Sidebar';
import { OverviewPage } from './pages/OverviewPage';
import { AlertQueuePage } from './pages/AlertQueuePage';
import { AlertDetailPage } from './pages/AlertDetailPage';
import { CasesPage } from './pages/CasesPage';
import { CaseDetailPage } from './pages/CaseDetailPage';
import { DetectionCenterPage } from './pages/DetectionCenterPage';
import { TelemetrySourcesPage } from './pages/TelemetrySourcesPage';
import { PlaybooksPage } from './pages/PlaybooksPage';
import { api } from './api/client';
import type { OverviewSummaryResponse } from './api/types';
import { CheckCircle2, AlertTriangle, Info, X } from 'lucide-react';

interface Toast {
  id: string;
  message: string;
  type: 'success' | 'error' | 'info';
}

export function App() {
  const [currentRoute, setCurrentRoute] = useState<NavRoute>('overview');
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [initialPlaybookAlertId, setInitialPlaybookAlertId] = useState<string | undefined>(undefined);

  const [overviewData, setOverviewData] = useState<OverviewSummaryResponse | null>(null);
  const [isLoadingOverview, setIsLoadingOverview] = useState<boolean>(true);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [toasts, setToasts] = useState<Toast[]>([]);

  // Persistent user preference for global GPU fluid simulation
  const [fluidEnabled, setFluidEnabled] = useState<boolean>(() => {
    const saved = localStorage.getItem('traceproof_fluid_active');
    if (saved !== null) return saved === 'true';
    return !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  });

  // Show Toast helper
  const showToast = useCallback((message: string, type: 'success' | 'error' | 'info' = 'info') => {
    const id = Math.random().toString(36).substring(2, 9);
    setToasts((prev) => [...prev, { id, message, type }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  const removeToast = (id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  };

  const handleToggleFluid = () => {
    setFluidEnabled((prev) => {
      const next = !prev;
      localStorage.setItem('traceproof_fluid_active', String(next));
      showToast(next ? 'Global Cyber Fluid Simulation: ACTIVE' : 'Global Cyber Fluid Simulation: PAUSED', 'info');
      return next;
    });
  };

  // Fetch overview summary for badges & header
  const fetchOverview = useCallback(async (quiet = false) => {
    if (!quiet) setIsRefreshing(true);
    try {
      const data = await api.getOverviewSummary();
      setOverviewData(data);
    } catch (err: any) {
      console.error('Failed to fetch overview metrics:', err);
      if (!quiet) showToast(err.message || 'Failed to refresh telemetry', 'error');
    } finally {
      setIsLoadingOverview(false);
      setIsRefreshing(false);
    }
  }, [showToast]);

  useEffect(() => {
    fetchOverview(true);
    const interval = setInterval(() => {
      fetchOverview(true);
    }, 30000); // 30s background poll
    return () => clearInterval(interval);
  }, [fetchOverview]);

  // Route switcher
  const handleRouteChange = (route: NavRoute) => {
    setSelectedAlertId(null);
    setSelectedCaseId(null);
    setCurrentRoute(route);
  };

  // Navigate helper from overview or other components
  const handleNavigate = (route: 'alerts' | 'cases' | 'detections' | 'sources' | 'playbooks', targetId?: string) => {
    if (route === 'alerts' && targetId) {
      setSelectedCaseId(null);
      setSelectedAlertId(targetId);
      setCurrentRoute('alerts');
    } else if (route === 'cases' && targetId) {
      setSelectedAlertId(null);
      setSelectedCaseId(targetId);
      setCurrentRoute('cases');
    } else if (route === 'playbooks' && targetId) {
      setSelectedAlertId(null);
      setSelectedCaseId(null);
      setInitialPlaybookAlertId(targetId);
      setCurrentRoute('playbooks');
    } else {
      setSelectedAlertId(null);
      setSelectedCaseId(null);
      setCurrentRoute(route);
    }
  };

  // Quick ingest sample from empty state or overview
  const handleIngestSample = async () => {
    try {
      showToast('Ingesting synthetic brute-force telemetry (AUTH-001)...', 'info');
      const res = await api.ingestSourceTelemetry('auth-collector-01', {
        samplePreset: 'auth_bruteforce',
      });
      showToast(
        `Ingested ${res.accepted_count} events. Generated ${res.alerts_generated} alert(s)!`,
        'success'
      );
      await fetchOverview();
      setCurrentRoute('alerts');
    } catch (err: any) {
      showToast(err.message || 'Sample ingestion failed', 'error');
    }
  };

  return (
    <AppShell
      currentRoute={currentRoute}
      onRouteChange={handleRouteChange}
      onRefresh={() => fetchOverview(false)}
      isRefreshing={isRefreshing}
      unassignedAlertsCount={overviewData?.unassigned_alerts}
      openCasesCount={overviewData?.open_cases}
      fluidEnabled={fluidEnabled}
      onToggleFluid={handleToggleFluid}
    >
      {/* Toast Notification Container */}
      <div className="fixed bottom-5 right-5 z-50 flex flex-col gap-2 max-w-sm pointer-events-none">
        <AnimatePresence>
          {toasts.map((toast) => (
            <motion.div
              key={toast.id}
              initial={{ opacity: 0, y: 15, scale: 0.95 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, x: 20 }}
              className={`pointer-events-auto p-3.5 rounded-xl border shadow-2xl flex items-start gap-3 backdrop-blur-md font-mono ${
                toast.type === 'success'
                  ? 'bg-[#101722]/95 border-[#71F0AB]/40 text-[#71F0AB]'
                  : toast.type === 'error'
                  ? 'bg-[#101722]/95 border-[#EF4444]/40 text-[#EF4444]'
                  : 'bg-[#101722]/95 border-[#43D4F4]/40 text-[#43D4F4]'
              }`}
            >
              {toast.type === 'success' && <CheckCircle2 className="w-4 h-4 text-[#71F0AB] shrink-0 mt-0.5" />}
              {toast.type === 'error' && <AlertTriangle className="w-4 h-4 text-[#EF4444] shrink-0 mt-0.5" />}
              {toast.type === 'info' && <Info className="w-4 h-4 text-[#43D4F4] shrink-0 mt-0.5" />}
              <div className="flex-1 text-xs leading-relaxed font-sans text-[#E2E8F0]">{toast.message}</div>
              <button
                onClick={() => removeToast(toast.id)}
                className="text-[#64748B] hover:text-[#F8FAFC] p-0.5 rounded cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </motion.div>
          ))}
        </AnimatePresence>
      </div>

      {/* Main Route Content */}
      <AnimatePresence mode="wait">
        {/* OVERVIEW ROUTE */}
        {currentRoute === 'overview' && (
          <motion.div
            key="overview"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.15 }}
          >
            <OverviewPage
              data={overviewData}
              loading={isLoadingOverview}
              onNavigate={handleNavigate}
              onIngestSample={handleIngestSample}
            />
          </motion.div>
        )}

        {/* ALERTS ROUTE */}
        {currentRoute === 'alerts' && (
          <motion.div
            key="alerts"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.15 }}
          >
            {selectedAlertId ? (
              <AlertDetailPage
                alertId={selectedAlertId}
                onBack={() => setSelectedAlertId(null)}
                onNavigateToCase={(caseId) => {
                  setSelectedAlertId(null);
                  setSelectedCaseId(caseId);
                  setCurrentRoute('cases');
                }}
                onNavigateToPlaybook={(_playbookId) => {
                  setSelectedAlertId(null);
                  setInitialPlaybookAlertId(selectedAlertId);
                  setCurrentRoute('playbooks');
                }}
                onShowToast={showToast}
                onRefreshParent={() => fetchOverview(true)}
              />
            ) : (
              <AlertQueuePage
                onSelectAlert={(alertId) => setSelectedAlertId(alertId)}
                onShowToast={showToast}
                onRefreshParent={() => fetchOverview(true)}
              />
            )}
          </motion.div>
        )}

        {/* CASES ROUTE */}
        {currentRoute === 'cases' && (
          <motion.div
            key="cases"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.15 }}
          >
            {selectedCaseId ? (
              <CaseDetailPage
                caseId={selectedCaseId}
                onBack={() => setSelectedCaseId(null)}
                onSelectAlert={(alertId) => {
                  setSelectedCaseId(null);
                  setSelectedAlertId(alertId);
                  setCurrentRoute('alerts');
                }}
                onShowToast={showToast}
                onRefreshParent={() => fetchOverview(true)}
              />
            ) : (
              <CasesPage
                onSelectCase={(caseId) => setSelectedCaseId(caseId)}
                onShowToast={showToast}
                onRefreshParent={() => fetchOverview(true)}
              />
            )}
          </motion.div>
        )}

        {/* DETECTIONS ROUTE */}
        {currentRoute === 'detections' && (
          <motion.div
            key="detections"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.15 }}
          >
            <DetectionCenterPage />
          </motion.div>
        )}

        {/* SOURCES & INGESTION ROUTE */}
        {currentRoute === 'sources' && (
          <motion.div
            key="sources"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.15 }}
          >
            <TelemetrySourcesPage
              onViewAlerts={() => {
                setSelectedAlertId(null);
                setCurrentRoute('alerts');
              }}
            />
          </motion.div>
        )}

        {/* PLAYBOOKS ROUTE */}
        {currentRoute === 'playbooks' && (
          <motion.div
            key="playbooks"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.15 }}
          >
            <PlaybooksPage
              initialAlertId={initialPlaybookAlertId}
              onViewAlertDetail={(alertId) => {
                setSelectedAlertId(alertId);
                setCurrentRoute('alerts');
              }}
            />
          </motion.div>
        )}
      </AnimatePresence>
    </AppShell>
  );
}

export default App;
