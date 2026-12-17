import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from './App';

function jsonResponse(data, ok = true) {
  return Promise.resolve({
    ok,
    headers: new Headers({ 'content-type': 'application/json' }),
    json: () => Promise.resolve(data),
  });
}

describe('AgentGuard Full 9-Module UI', () => {
  beforeEach(() => {
    sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it('renders login screen when unauthenticated', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() => jsonResponse({ status: 'ok', database: 'connected', llm_provider: 'mock' }))
    );

    render(<App />);
    expect(await screen.findByText('AgentGuard')).toBeInTheDocument();
    expect(screen.getByText('Your AI. Your Data. Your Rules.')).toBeInTheDocument();
  });

  it('navigates across all 9 modules with real API responses', async () => {
    const fetchMock = vi.fn((url) => {
      if (url.endsWith('/health')) {
        return jsonResponse({ status: 'ok', database: 'connected', llm_provider: 'mock' });
      }
      if (url.endsWith('/auth/login')) {
        return jsonResponse({
          access_token: 'jwt-test-token',
          user: { id: 1, username: 'alex', email: 'alex@agentguard.local', role: 'admin' },
        });
      }
      if (url.endsWith('/dashboard/summary')) {
        return jsonResponse({
          total_agents: 3,
          active_agents: 3,
          active_permissions: 3,
          blocked_actions: 1,
          total_data_access_events: 2,
          pending_approvals: 0,
          security_alerts: 1,
          allowed_vs_denied: { allowed: 1, denied: 1 },
          access_by_category: [{ category: 'college', count: 1 }],
          activity_over_time: [{ label: '10:00', allowed: 1, denied: 1, threats: 0 }],
          incident_trends: [{ type: 'Policy Denials', count: 1 }],
          recent_activity: [],
        });
      }
      if (url.endsWith('/agents')) {
        return jsonResponse([
          {
            id: 1,
            name: 'Academic Assistant',
            description: 'Reads college emails',
            role: 'academic_assistant',
            status: 'active',
            trust_level: 'restricted',
            allowed_tools: ['email_reader', 'calendar_reader'],
            llm_provider: 'mock',
          },
        ]);
      }
      if (url.endsWith('/agents/resources')) return jsonResponse([]);
      if (url.endsWith('/agents/1')) return jsonResponse({ agent: { id: 1 }, permissions: [], recent_activity: [] });
      if (url.endsWith('/permissions')) return jsonResponse([]);
      if (url.endsWith('/approvals')) return jsonResponse([]);
      if (url.endsWith('/provenance/graph')) return jsonResponse({ nodes: [], edges: [] });
      if (url.endsWith('/firewall/rules')) return jsonResponse([]);
      if (url.endsWith('/firewall/events')) return jsonResponse([]);
      if (url.endsWith('/threats')) return jsonResponse([]);
      if (url.includes('/memory/deletions')) return jsonResponse([]);
      if (url.includes('/memory')) return jsonResponse([]);
      if (url.includes('/audit')) return jsonResponse({ total: 0, items: [] });
      if (url.endsWith('/scenarios')) {
        return jsonResponse([
          { key: 'A', title: 'Scenario A: Authorized Access', description: 'Permitted college email', expected_outcome: 'ALLOW' },
        ]);
      }
      if (url.endsWith('/settings')) {
        return jsonResponse({
          app_name: 'AgentGuard',
          app_env: 'development',
          llm_provider: 'mock',
          llm_model: 'mock-agentguard-v1',
          chroma_enabled: false,
          external_api_key_configured: false,
          preferences: { default_policy_mode: 'default_deny' },
        });
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /Sign In to Security Console/i }));
    expect(await screen.findByText('Security Overview')).toBeInTheDocument();

    const navChecks = [
      ['AI Agents', 'Execute Agent Task (LangGraph + Security Kernel)'],
      ['Permissions', 'Intelligent Permission Engine'],
      ['Data Provenance', 'Data Provenance Tracker'],
      ['Flow Firewall', 'Information Flow Firewall'],
      ['Threat Detection', 'Deterministic Untrusted Content Scanner'],
      ['Memory Management', 'Deletion Scope Transparency:'],
      ['Audit Logs', 'Live Security Scenarios (A–H)'],
      ['Settings', 'Runtime Environment Status'],
    ];

    for (const [navLabel, expectedText] of navChecks) {
      fireEvent.click(screen.getByRole('button', { name: navLabel }));
      expect(await screen.findByText(expectedText)).toBeInTheDocument();
    }
  });
});
