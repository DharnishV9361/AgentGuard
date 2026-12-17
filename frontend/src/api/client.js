const API_BASE = '/api/v1';

export class ApiError extends Error {
  constructor(message, status, details = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.details = details;
  }
}

export function getStoredToken() {
  return sessionStorage.getItem('agentguard_token');
}

export function setStoredToken(token) {
  if (token) {
    sessionStorage.setItem('agentguard_token', token);
  } else {
    sessionStorage.removeItem('agentguard_token');
  }
}

async function request(path, options = {}) {
  const token = getStoredToken();
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  const isJson = response.headers.get('content-type')?.includes('application/json');
  const body = isJson ? await response.json() : null;

  if (!response.ok) {
    throw new ApiError(
      body?.detail || `Request failed with status ${response.status}`,
      response.status,
      body
    );
  }
  return body;
}

export const api = {
  health: () => request('/health'),
  login: (username, password) =>
    request('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  register: (username, email, password) =>
    request('/auth/register', {
      method: 'POST',
      body: JSON.stringify({ username, email, password }),
    }),
  me: () => request('/auth/me'),
  dashboardSummary: () => request('/dashboard/summary'),

  // Module 2: AI Agents & Mock Tools
  listAgents: () => request('/agents'),
  listResources: () => request('/agents/resources'),
  createAgent: (payload) =>
    request('/agents', { method: 'POST', body: JSON.stringify(payload) }),
  getAgentDetail: (agentId) => request(`/agents/${agentId}`),
  updateAgent: (agentId, payload) =>
    request(`/agents/${agentId}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  revokeAgent: (agentId) =>
    request(`/agents/${agentId}/revoke`, { method: 'POST' }),
  executeAgent: (agentId, payload) =>
    request(`/agents/${agentId}/execute`, { method: 'POST', body: JSON.stringify(payload) }),

  // Module 3: Permission Engine & Approvals
  listPermissions: (agentId = null) =>
    request(agentId ? `/permissions?agent_id=${agentId}` : '/permissions'),
  createPermission: (payload) =>
    request('/permissions', { method: 'POST', body: JSON.stringify(payload) }),
  revokePermission: (ruleId) =>
    request(`/permissions/${ruleId}/revoke`, { method: 'POST' }),
  evaluatePermission: (payload) =>
    request('/permissions/evaluate', { method: 'POST', body: JSON.stringify(payload) }),
  listApprovals: (status = null) =>
    request(status ? `/approvals?status=${status}` : '/approvals'),
  decideApproval: (approvalId, payload) =>
    request(`/approvals/${approvalId}/decide`, { method: 'POST', body: JSON.stringify(payload) }),

  // Module 4: Data Provenance
  provenanceGraph: () => request('/provenance/graph'),
  provenanceLineage: (dataId) => request(`/provenance/items/${encodeURIComponent(dataId)}`),

  // Module 5: Information Flow Firewall
  listFlowRules: () => request('/firewall/rules'),
  createFlowRule: (payload) =>
    request('/firewall/rules', { method: 'POST', body: JSON.stringify(payload) }),
  listFlowEvents: () => request('/firewall/events'),
  evaluateFlow: (payload) =>
    request('/firewall/evaluate', { method: 'POST', body: JSON.stringify(payload) }),

  // Module 6: Prompt Injection Protection
  listThreats: () => request('/threats'),
  scanThreat: (payload) =>
    request('/threats/scan', { method: 'POST', body: JSON.stringify(payload) }),

  // Module 7: Memory Management & Selective Forgetting
  listMemories: (query = '') =>
    request(query ? `/memory?q=${encodeURIComponent(query)}` : '/memory'),
  createMemory: (payload) =>
    request('/memory', { method: 'POST', body: JSON.stringify(payload) }),
  forgetMemory: (memoryId, cascade = true) =>
    request(`/memory/${memoryId}?cascade=${cascade}`, { method: 'DELETE' }),
  listMemoryDeletions: () => request('/memory/deletions'),

  // Module 8: Audit Logs, Scenarios & Settings
  listAuditLogs: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
    });
    const str = qs.toString();
    return request(str ? `/audit?${str}` : '/audit');
  },
  listScenarios: () => request('/scenarios'),
  runScenario: (key) => request(`/scenarios/${key}/run`, { method: 'POST' }),
  getSettings: () => request('/settings'),
  updateSettings: (preferences) =>
    request('/settings', { method: 'PATCH', body: JSON.stringify({ preferences }) }),
};
