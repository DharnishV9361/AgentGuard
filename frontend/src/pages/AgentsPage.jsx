import { useCallback, useEffect, useState } from 'react';
import {
  Bot,
  Play,
  Plus,
  Power,
  ShieldBan,
  Wrench,
} from 'lucide-react';
import { api } from '../api/client';
import { Badge, Button, Card } from '../components/ui/Primitives';
import {
  ConfirmModal,
  EmptyState,
  ErrorState,
  LoadingState,
} from '../components/ui/StateViews';

const ALL_TOOLS = ['email_reader', 'file_reader', 'calendar_reader', 'outbound_gateway'];

export function AgentsPage() {
  const [agents, setAgents] = useState([]);
  const [resources, setResources] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [banner, setBanner] = useState(null);

  // Create form
  const [showCreate, setShowCreate] = useState(false);
  const [newName, setNewName] = useState('');
  const [newRole, setNewRole] = useState('personal_assistant');
  const [newDesc, setNewDesc] = useState('');
  const [newTrust, setNewTrust] = useState('restricted');
  const [newTools, setNewTools] = useState(['email_reader']);

  // Execute task form
  const [execTool, setExecTool] = useState('email_reader');
  const [execResource, setExecResource] = useState('college/cs401_midterm');
  const [execPurpose, setExecPurpose] = useState('academic_scheduling');
  const [execPrompt, setExecPrompt] = useState('Summarize the selected item.');
  const [execResult, setExecResult] = useState(null);
  const [executing, setExecuting] = useState(false);

  // Confirm revoke modal
  const [revokeTarget, setRevokeTarget] = useState(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [agentList, resList] = await Promise.all([api.listAgents(), api.listResources()]);
      setAgents(agentList);
      setResources(resList);
      if (agentList.length > 0) {
        setSelectedId((prev) => prev || agentList[0].id);
      }
    } catch (err) {
      setError(err.message || 'Failed to load AI agents.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const loadDetail = useCallback(async (id) => {
    if (!id) return;
    try {
      const data = await api.getAgentDetail(id);
      setDetail(data);
    } catch (err) {
      setBanner({ type: 'error', text: err.message });
    }
  }, []);

  useEffect(() => {
    if (selectedId) loadDetail(selectedId);
  }, [selectedId, loadDetail]);

  const filteredResources = resources.filter((r) => r.tool_name === execTool);

  useEffect(() => {
    if (filteredResources.length > 0 && !filteredResources.some((r) => r.resource_id === execResource)) {
      setExecResource(filteredResources[0].resource_id);
    }
  }, [execTool, filteredResources, execResource]);

  const handleCreate = async (e) => {
    e.preventDefault();
    setBanner(null);
    try {
      const created = await api.createAgent({
        name: newName,
        role: newRole,
        description: newDesc,
        trust_level: newTrust,
        allowed_tools: newTools,
      });
      setShowCreate(false);
      setNewName('');
      setNewDesc('');
      setBanner({ type: 'success', text: `Registered agent '${created.name}'.` });
      await loadData();
      setSelectedId(created.id);
    } catch (err) {
      setBanner({ type: 'error', text: err.message });
    }
  };

  const handleToggleStatus = async (agent) => {
    const nextStatus = agent.status === 'active' ? 'inactive' : 'active';
    try {
      await api.updateAgent(agent.id, { status: nextStatus });
      setBanner({ type: 'success', text: `Agent '${agent.name}' set to ${nextStatus}.` });
      await loadData();
      await loadDetail(agent.id);
    } catch (err) {
      setBanner({ type: 'error', text: err.message });
    }
  };

  const handleToggleTool = async (agent, toolName) => {
    const current = agent.allowed_tools || [];
    const next = current.includes(toolName)
      ? current.filter((t) => t !== toolName)
      : [...current, toolName];
    try {
      await api.updateAgent(agent.id, { allowed_tools: next });
      setBanner({ type: 'success', text: `Updated allowed tools for '${agent.name}'.` });
      await loadData();
      await loadDetail(agent.id);
    } catch (err) {
      setBanner({ type: 'error', text: err.message });
    }
  };

  const handleConfirmRevoke = async () => {
    if (!revokeTarget) return;
    try {
      await api.revokeAgent(revokeTarget.id);
      setBanner({
        type: 'success',
        text: `Revoked '${revokeTarget.name}' and deactivated all its active permissions.`,
      });
      const revokedId = revokeTarget.id;
      setRevokeTarget(null);
      await loadData();
      await loadDetail(revokedId);
    } catch (err) {
      setBanner({ type: 'error', text: err.message });
      setRevokeTarget(null);
    }
  };

  const handleExecute = async (e) => {
    e.preventDefault();
    if (!selectedId) return;
    setExecuting(true);
    setExecResult(null);
    try {
      const res = await api.executeAgent(selectedId, {
        task_prompt: execPrompt,
        tool_name: execTool,
        resource_id: execResource,
        operation: 'read',
        purpose: execPurpose,
        destination: 'agent_context',
      });
      setExecResult(res);
      await loadDetail(selectedId);
    } catch (err) {
      setBanner({ type: 'error', text: err.message });
    } finally {
      setExecuting(false);
    }
  };

  if (loading) return <LoadingState message="Loading AI agents and tool registry..." />;
  if (error) return <ErrorState message={error} onRetry={loadData} />;

  const selectedAgent = agents.find((a) => a.id === selectedId);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-[#102D3A]">AI Agents</h2>
          <p className="text-sm text-[#64808C]">
            Register agents, configure sandboxed mock tools, inspect activity, and test LangGraph security enforcement.
          </p>
        </div>
        <Button onClick={() => setShowCreate((v) => !v)}>
          <Plus className="w-4 h-4" />
          {showCreate ? 'Close Form' : 'Register Agent'}
        </Button>
      </div>

      {banner && (
        <div
          className={`p-3.5 rounded-xl border text-xs font-medium ${
            banner.type === 'error'
              ? 'bg-[#E85D75]/10 border-[#E85D75]/40 text-[#C0304B]'
              : 'bg-[#16A085]/10 border-[#16A085]/30 text-[#16A085]'
          }`}
        >
          {banner.text}
        </div>
      )}

      {showCreate && (
        <Card>
          <h3 className="text-sm font-semibold text-[#102D3A] mb-4">Register New AI Agent</h3>
          <form onSubmit={handleCreate} className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">Agent Name</label>
              <input
                type="text"
                required
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="e.g. Study Planner Bot"
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">Role</label>
              <input
                type="text"
                required
                value={newRole}
                onChange={(e) => setNewRole(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">Trust Level</label>
              <select
                value={newTrust}
                onChange={(e) => setNewTrust(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-sm bg-white"
              >
                <option value="restricted">restricted</option>
                <option value="untrusted">untrusted</option>
                <option value="standard">standard</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">Description</label>
              <input
                type="text"
                value={newDesc}
                onChange={(e) => setNewDesc(e.target.value)}
                placeholder="Purpose and scope"
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-sm"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block text-xs font-medium text-[#102D3A] mb-2">Allowed Mock Tools</label>
              <div className="flex flex-wrap gap-3">
                {ALL_TOOLS.map((tool) => (
                  <label key={tool} className="inline-flex items-center gap-2 text-xs text-[#102D3A]">
                    <input
                      type="checkbox"
                      checked={newTools.includes(tool)}
                      onChange={() =>
                        setNewTools((prev) =>
                          prev.includes(tool) ? prev.filter((t) => t !== tool) : [...prev, tool]
                        )
                      }
                    />
                    {tool}
                  </label>
                ))}
              </div>
            </div>
            <div className="md:col-span-2 flex justify-end">
              <Button type="submit">Create Agent</Button>
            </div>
          </form>
        </Card>
      )}

      {agents.length === 0 ? (
        <EmptyState
          title="No AI agents registered"
          description="Register an AI agent to configure tools and test permission boundaries."
        />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-5 space-y-3">
            {agents.map((agent) => {
              const isSelected = agent.id === selectedId;
              return (
                <div
                  key={agent.id}
                  onClick={() => setSelectedId(agent.id)}
                  className={`ag-card p-4 cursor-pointer transition-colors ${
                    isSelected ? 'border-[#00D9E8] ring-2 ring-[#B9F4F7]' : 'hover:border-[#56DCE9]'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <div className="p-2 rounded-lg bg-[#B9F4F7]/60 text-[#102D3A]">
                        <Bot className="w-4 h-4" />
                      </div>
                      <div>
                        <h3 className="text-sm font-semibold text-[#102D3A]">{agent.name}</h3>
                        <p className="text-xs text-[#64808C]">{agent.role}</p>
                      </div>
                    </div>
                    <Badge
                      variant={
                        agent.status === 'active'
                          ? 'success'
                          : agent.status === 'revoked'
                          ? 'danger'
                          : 'warning'
                      }
                    >
                      {agent.status}
                    </Badge>
                  </div>
                  <p className="mt-2.5 text-xs text-[#64808C]">{agent.description}</p>
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {(agent.allowed_tools || []).map((t) => (
                      <Badge key={t} variant="cyan">
                        {t}
                      </Badge>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>

          <div className="lg:col-span-7 space-y-5">
            {selectedAgent && (
              <>
                <Card>
                  <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-[#D7F0F3]">
                    <div>
                      <h3 className="text-base font-bold text-[#102D3A]">{selectedAgent.name}</h3>
                      <p className="text-xs text-[#64808C]">
                        Trust level: <span className="font-semibold">{selectedAgent.trust_level}</span> · Provider:{' '}
                        {selectedAgent.llm_provider}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      {selectedAgent.status !== 'revoked' && (
                        <>
                          <Button variant="secondary" onClick={() => handleToggleStatus(selectedAgent)}>
                            <Power className="w-4 h-4" />
                            {selectedAgent.status === 'active' ? 'Deactivate' : 'Activate'}
                          </Button>
                          <Button variant="danger" onClick={() => setRevokeTarget(selectedAgent)}>
                            <ShieldBan className="w-4 h-4" />
                            Revoke Access
                          </Button>
                        </>
                      )}
                    </div>
                  </div>

                  <div className="mt-4">
                    <p className="text-xs font-semibold text-[#102D3A] flex items-center gap-1.5 mb-2">
                      <Wrench className="w-3.5 h-3.5 text-[#00D9E8]" />
                      Configured Tools {selectedAgent.status === 'revoked' ? '(locked — agent revoked)' : '(click to toggle)'}
                    </p>
                    <div className="flex flex-wrap gap-2">
                      {ALL_TOOLS.map((tool) => {
                        const enabled = (selectedAgent.allowed_tools || []).includes(tool);
                        return (
                          <button
                            key={tool}
                            type="button"
                            disabled={selectedAgent.status === 'revoked'}
                            onClick={() => handleToggleTool(selectedAgent, tool)}
                            className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors disabled:opacity-50 disabled:cursor-not-allowed ${
                              enabled
                                ? 'bg-[#B9F4F7]/60 border-[#00D9E8] text-[#102D3A]'
                                : 'bg-white border-[#D7F0F3] text-[#64808C]'
                            }`}
                          >
                            {enabled ? '✓ ' : '+ '}
                            {tool}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </Card>

                <Card>
                  <h3 className="text-sm font-semibold text-[#102D3A] mb-3">
                    Execute Agent Task (LangGraph + Security Kernel)
                  </h3>
                  <form onSubmit={handleExecute} className="space-y-3">
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                      <div>
                        <label className="block text-xs font-medium text-[#102D3A] mb-1">Tool</label>
                        <select
                          value={execTool}
                          onChange={(e) => setExecTool(e.target.value)}
                          className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
                        >
                          <option value="email_reader">email_reader</option>
                          <option value="file_reader">file_reader</option>
                          <option value="calendar_reader">calendar_reader</option>
                        </select>
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-[#102D3A] mb-1">Mock Resource</label>
                        <select
                          value={execResource}
                          onChange={(e) => setExecResource(e.target.value)}
                          className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
                        >
                          {filteredResources.map((r) => (
                            <option key={r.resource_id} value={r.resource_id}>
                              {r.resource_id} ({r.category}/{r.sensitivity})
                            </option>
                          ))}
                        </select>
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-[#102D3A] mb-1">Task Purpose</label>
                        <input
                          type="text"
                          value={execPurpose}
                          onChange={(e) => setExecPurpose(e.target.value)}
                          className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
                        />
                      </div>
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-[#102D3A] mb-1">User Request Prompt</label>
                      <input
                        type="text"
                        value={execPrompt}
                        onChange={(e) => setExecPrompt(e.target.value)}
                        className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
                      />
                    </div>
                    <Button type="submit" disabled={executing}>
                      <Play className="w-4 h-4" />
                      {executing ? 'Evaluating & Executing...' : 'Run Through Security Kernel'}
                    </Button>
                  </form>

                  {execResult && (
                    <div className="mt-4 p-4 rounded-xl bg-[#F4FBFD] border border-[#D7F0F3] space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-semibold text-[#102D3A]">Kernel Decision</span>
                        <Badge
                          variant={
                            execResult.decision === 'ALLOW'
                              ? 'success'
                              : execResult.decision === 'REQUIRE_APPROVAL'
                              ? 'warning'
                              : 'danger'
                          }
                        >
                          {execResult.decision}
                        </Badge>
                      </div>
                      <p className="text-xs text-[#102D3A]">{execResult.reason}</p>
                      {execResult.agent_summary && (
                        <p className="text-xs text-[#64808C] border-t border-[#D7F0F3] pt-2">
                          <span className="font-semibold text-[#102D3A]">Agent Output:</span>{' '}
                          {execResult.agent_summary}
                        </p>
                      )}
                      {execResult.data && (
                        <pre className="text-[11px] bg-white p-2.5 rounded-lg border border-[#D7F0F3] overflow-x-auto">
                          {JSON.stringify(execResult.data, null, 2)}
                        </pre>
                      )}
                    </div>
                  )}
                </Card>

                <Card>
                  <h3 className="text-sm font-semibold text-[#102D3A] mb-3">
                    Agent Permissions ({detail?.permissions?.length || 0}) & Recent Activity
                  </h3>
                  {detail?.recent_activity?.length ? (
                    <div className="space-y-2">
                      {detail.recent_activity.slice(0, 5).map((item) => (
                        <div
                          key={item.id}
                          className="flex items-center justify-between text-xs p-2.5 rounded-lg bg-[#F4FBFD] border border-[#D7F0F3]"
                        >
                          <div className="min-w-0 pr-3">
                            <span className="font-semibold text-[#102D3A]">{item.resource}</span>
                            <p className="text-[#64808C] truncate">{item.reason}</p>
                          </div>
                          <Badge
                            variant={
                              item.decision === 'ALLOW'
                                ? 'success'
                                : item.decision === 'REQUIRE_APPROVAL'
                                ? 'warning'
                                : 'danger'
                            }
                          >
                            {item.decision}
                          </Badge>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-[#64808C]">No activity recorded for this agent yet.</p>
                  )}
                </Card>
              </>
            )}
          </div>
        </div>
      )}

      <ConfirmModal
        open={Boolean(revokeTarget)}
        title="Revoke AI Agent Access"
        message={`Revoking '${revokeTarget?.name}' will immediately deactivate the agent and revoke all its active permission rules. Continue?`}
        confirmLabel="Revoke Access"
        onConfirm={handleConfirmRevoke}
        onCancel={() => setRevokeTarget(null)}
      />
    </div>
  );
}
