import { useEffect, useState } from 'react';
import { api } from './api/client';
import { AuthProvider, useAuth } from './context/AuthContext';
import { AppShell } from './components/layout/AppShell';
import { LoadingState } from './components/ui/StateViews';
import { LoginPage } from './pages/LoginPage';
import { OverviewPage } from './pages/OverviewPage';
import { AgentsPage } from './pages/AgentsPage';
import { PermissionsPage } from './pages/PermissionsPage';
import { ProvenancePage } from './pages/ProvenancePage';
import { FirewallPage } from './pages/FirewallPage';
import { ThreatDetectionPage } from './pages/ThreatDetectionPage';
import { MemoryPage } from './pages/MemoryPage';
import { AuditLogsPage } from './pages/AuditLogsPage';
import { SettingsPage } from './pages/SettingsPage';

function AuthenticatedApp() {
  const { user, loading, logout } = useAuth();
  const [activePage, setActivePage] = useState('overview');
  const [backendHealth, setBackendHealth] = useState(null);

  useEffect(() => {
    api
      .health()
      .then(setBackendHealth)
      .catch(() => setBackendHealth({ status: 'degraded' }));
  }, []);

  if (loading) {
    return (
      <div className="min-h-screen bg-[#F4FBFD] flex items-center justify-center p-4">
        <div className="w-full max-w-md">
          <LoadingState message="Verifying AgentGuard session..." />
        </div>
      </div>
    );
  }

  if (!user) {
    return <LoginPage />;
  }

  const renderPage = () => {
    switch (activePage) {
      case 'overview':
        return <OverviewPage backendHealth={backendHealth} />;
      case 'agents':
        return <AgentsPage />;
      case 'permissions':
        return <PermissionsPage />;
      case 'provenance':
        return <ProvenancePage />;
      case 'firewall':
        return <FirewallPage />;
      case 'threats':
        return <ThreatDetectionPage />;
      case 'memory':
        return <MemoryPage />;
      case 'audit':
        return <AuditLogsPage />;
      case 'settings':
        return <SettingsPage />;
      default:
        return <OverviewPage backendHealth={backendHealth} />;
    }
  };

  return (
    <AppShell
      activePage={activePage}
      onNavigate={setActivePage}
      user={user}
      onLogout={logout}
      backendHealth={backendHealth}
    >
      {renderPage()}
    </AppShell>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <AuthenticatedApp />
    </AuthProvider>
  );
}
