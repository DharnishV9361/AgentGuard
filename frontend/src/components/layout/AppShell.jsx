import { useState } from 'react';
import {
  Activity,
  Bot,
  Database,
  FileText,
  GitBranch,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { Badge } from '../ui/Primitives';

export const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'agents', label: 'AI Agents', icon: Bot },
  { id: 'permissions', label: 'Permissions', icon: KeyRound },
  { id: 'provenance', label: 'Data Provenance', icon: GitBranch },
  { id: 'firewall', label: 'Flow Firewall', icon: Shield },
  { id: 'threats', label: 'Threat Detection', icon: ShieldAlert },
  { id: 'memory', label: 'Memory Management', icon: Database },
  { id: 'audit', label: 'Audit Logs', icon: FileText },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export function AppShell({ activePage, onNavigate, user, onLogout, backendHealth, children }) {
  const [mobileOpen, setMobileOpen] = useState(false);

  const navContent = (
    <div className="flex flex-col h-full">
      <div className="px-5 py-5 border-b border-[#D7F0F3] flex items-center gap-3">
        <div className="w-9 h-9 rounded-xl bg-[#00D9E8] flex items-center justify-center text-[#102D3A] shadow-sm">
          <ShieldCheck className="w-5 h-5" />
        </div>
        <div>
          <h1 className="text-base font-bold tracking-tight text-[#102D3A]">AgentGuard</h1>
          <p className="text-[11px] text-[#64808C]">Your AI. Your Data. Your Rules.</p>
        </div>
      </div>

      <nav className="flex-1 p-3 space-y-1 overflow-y-auto" aria-label="Primary Navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activePage === item.id;
          return (
            <button
              key={item.id}
              onClick={() => {
                onNavigate(item.id);
                setMobileOpen(false);
              }}
              className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm font-medium transition-colors ${
                active
                  ? 'bg-[#B9F4F7]/65 text-[#102D3A] border border-[#56DCE9]'
                  : 'text-[#64808C] hover:bg-[#F4FBFD] hover:text-[#102D3A] border border-transparent'
              }`}
            >
              <Icon className={`w-4 h-4 ${active ? 'text-[#00A8B5]' : ''}`} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      <div className="p-4 border-t border-[#D7F0F3] space-y-3">
        <div className="flex items-center justify-between text-xs">
          <span className="text-[#64808C] flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-[#00D9E8]" />
            Security Kernel
          </span>
          <Badge variant={backendHealth?.status === 'ok' ? 'success' : 'warning'}>
            {backendHealth?.status === 'ok' ? 'Online' : 'Checking'}
          </Badge>
        </div>
        <div className="flex items-center justify-between pt-2 border-t border-[#D7F0F3]">
          <div className="min-w-0">
            <p className="text-xs font-semibold text-[#102D3A] truncate">{user?.username}</p>
            <p className="text-[11px] text-[#64808C] truncate">{user?.email}</p>
          </div>
          <button
            onClick={onLogout}
            title="Sign out"
            className="p-2 rounded-lg text-[#64808C] hover:text-[#E85D75] hover:bg-[#F4FBFD] transition-colors"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[#F4FBFD]">
      <aside className="hidden lg:block w-64 bg-white border-r border-[#D7F0F3] shrink-0">
        {navContent}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div
            className="fixed inset-0 bg-[#102D3A]/30"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative w-64 bg-white h-full border-r border-[#D7F0F3] z-50">
            <button
              onClick={() => setMobileOpen(false)}
              className="absolute top-4 right-3 p-1.5 text-[#64808C]"
              aria-label="Close navigation"
            >
              <X className="w-5 h-5" />
            </button>
            {navContent}
          </aside>
        </div>
      )}

      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 bg-white border-b border-[#D7F0F3] px-4 lg:px-8 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-2 rounded-lg border border-[#D7F0F3] text-[#102D3A]"
              aria-label="Open navigation"
            >
              <Menu className="w-4 h-4" />
            </button>
            <span className="text-sm font-semibold text-[#102D3A]">
              {NAV_ITEMS.find((n) => n.id === activePage)?.label || 'Overview'}
            </span>
          </div>
          <div className="flex items-center gap-3">
            <Badge variant="cyan">Default-Deny Enforcement</Badge>
            <span className="hidden sm:inline text-xs text-[#64808C]">
              Provider: {backendHealth?.llm_provider || 'mock'}
            </span>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-8 max-w-7xl w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
