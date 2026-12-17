import { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, KeyRound, Plus, ShieldAlert, XCircle } from 'lucide-react';
import { api } from '../api/client';
import { Badge, Button, Card } from '../components/ui/Primitives';
import {
  ConfirmModal,
  EmptyState,
  ErrorState,
  LoadingState,
} from '../components/ui/StateViews';

export function PermissionsPage() {
  const [agents, setAgents] = useState([]);
  const [rules, setRules] = useState([]);
  const [approvals, setApprovals] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [banner, setBanner] = useState(null);

  // Create rule state
  const [showCreate, setShowCreate] = useState(false);
  const [agentId, setAgentId] = useState('');
  const [resourceType, setResourceType] = useState('email');
  const [resourcePattern, setResourcePattern] = useState('college/*');
  const [categories, setCategories] = useState('college');
  const [maxSensitivity, setMaxSensitivity] = useState('internal');
  const [allowedFields, setAllowedFields] = useState('id,subject,sender,category,body');
  const [operations, setOperations] = useState('read');
  const [purpose, setPurpose] = useState('academic_scheduling');
  const [destinations, setDestinations] = useState('agent_context');
  const [effect, setEffect] = useState('ALLOW');
  const [expiresMinutes, setExpiresMinutes] = useState('');

  // Dry-run evaluation state
  const [evalAgentId, setEvalAgentId] = useState('');
  const [evalType, setEvalType] = useState('email');
  const [evalResourceId, setEvalResourceId] = useState('personal/bank_statement');
  const [evalCategory, setEvalCategory] = useState('personal');
  const [evalSensitivity, setEvalSensitivity] = useState('confidential');
  const [evalOp, setEvalOp] = useState('read');
  const [evalPurpose, setEvalPurpose] = useState('academic_scheduling');
  const [evalDest, setEvalDest] = useState('agent_context');
  const [evalTrace, setEvalTrace] = useState(null);

  const [revokeRuleTarget, setRevokeRuleTarget] = useState(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [agentList, ruleList, approvalList] = await Promise.all([
        api.listAgents(),
        api.listPermissions(),
        api.listApprovals(),
      ]);
      setAgents(agentList);
      setRules(ruleList);
      setApprovals(approvalList);
      if (agentList.length > 0) {
        setAgentId((prev) => prev || String(agentList[0].id));
        setEvalAgentId((prev) => prev || String(agentList[0].id));
      }
    } catch (err) {
      setError(err.message || 'Failed to load permission policies.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleCreateRule = async (e) => {
    e.preventDefault();
    setBanner(null);
    try {
      await api.createPermission({
        agent_id: Number(agentId),
        resource_type: resourceType,
        resource_pattern: resourcePattern,
        allowed_categories: categories.split(',').map((s) => s.trim()).filter(Boolean),
        max_sensitivity: maxSensitivity,
        allowed_fields: allowedFields.split(',').map((s) => s.trim()).filter(Boolean),
        operations: operations.split(',').map((s) => s.trim()).filter(Boolean),
        purpose,
        destination_allowlist: destinations.split(',').map((s) => s.trim()).filter(Boolean),
        requires_approval: effect === 'REQUIRE_APPROVAL',
        effect,
        expires_in_minutes: expiresMinutes ? Number(expiresMinutes) : null,
      });
      setShowCreate(false);
      setBanner({ type: 'success', text: 'Permission rule created and enforced.' });
      await loadAll();
    } catch (err) {
      setBanner({ type: 'error', text: err.message });
    }
  };

  const handleConfirmRevoke = async () => {
    if (!revokeRuleTarget) return;
    try {
      await api.revokePermission(revokeRuleTarget.id);
      setBanner({ type: 'success', text: `Revoked permission rule #${revokeRuleTarget.id}.` });
      setRevokeRuleTarget(null);
      await loadAll();
    } catch (err) {
      setBanner({ type: 'error', text: err.message });
      setRevokeRuleTarget(null);
    }
  };

  const handleEvaluate = async (e) => {
    e.preventDefault();
    try {
      const trace = await api.evaluatePermission({
        agent_id: Number(evalAgentId),
        resource_type: evalType,
        resource_id: evalResourceId,
        category: evalCategory,
        sensitivity: evalSensitivity,
        operation: evalOp,
        purpose: evalPurpose,
        destination: evalDest,
      });
      setEvalTrace(trace);
    } catch (err) {
      setBanner({ type: 'error', text: err.message });
    }
  };

  const handleApprovalDecision = async (approvalId, decision) => {
    try {
      await api.decideApproval(approvalId, {
        decision,
        reason: `User explicitly ${decision}d request via Permissions console.`,
      });
      setBanner({ type: 'success', text: `Approval request #${approvalId} ${decision}d.` });
      await loadAll();
    } catch (err) {
      setBanner({ type: 'error', text: err.message });
    }
  };

  if (loading) return <LoadingState message="Loading deterministic policy rules..." />;
  if (error) return <ErrorState message={error} onRetry={loadAll} />;

  const agentNameById = Object.fromEntries(agents.map((a) => [a.id, a.name]));
  const pendingApprovals = approvals.filter((a) => a.status === 'pending');

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-[#102D3A]">Intelligent Permission Engine</h2>
          <p className="text-sm text-[#64808C]">
            Default-deny RBAC/ABAC policy enforcement with field-level, purpose-bound, and time-limited rules.
          </p>
        </div>
        <Button onClick={() => setShowCreate((v) => !v)}>
          <Plus className="w-4 h-4" />
          {showCreate ? 'Close Form' : 'New Permission Rule'}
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
          <h3 className="text-sm font-semibold text-[#102D3A] mb-4">Create Granular Permission Rule</h3>
          <form onSubmit={handleCreateRule} className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">Target Agent</label>
              <select
                value={agentId}
                onChange={(e) => setAgentId(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
              >
                {agents.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">Resource Type</label>
              <select
                value={resourceType}
                onChange={(e) => setResourceType(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
              >
                <option value="email">email</option>
                <option value="file">file</option>
                <option value="calendar">calendar</option>
                <option value="memory">memory</option>
                <option value="external_tool">external_tool</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">Resource Pattern</label>
              <input
                type="text"
                required
                value={resourcePattern}
                onChange={(e) => setResourcePattern(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">Allowed Categories (CSV)</label>
              <input
                type="text"
                value={categories}
                onChange={(e) => setCategories(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">Max Sensitivity</label>
              <select
                value={maxSensitivity}
                onChange={(e) => setMaxSensitivity(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
              >
                <option value="public">public</option>
                <option value="internal">internal</option>
                <option value="confidential">confidential</option>
                <option value="restricted">restricted</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">Effect</label>
              <select
                value={effect}
                onChange={(e) => setEffect(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
              >
                <option value="ALLOW">ALLOW</option>
                <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
                <option value="DENY">DENY</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">Allowed Fields (CSV)</label>
              <input
                type="text"
                value={allowedFields}
                onChange={(e) => setAllowedFields(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">Operations (CSV)</label>
              <input
                type="text"
                value={operations}
                onChange={(e) => setOperations(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">Purpose</label>
              <input
                type="text"
                required
                value={purpose}
                onChange={(e) => setPurpose(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">Destination Allowlist</label>
              <input
                type="text"
                value={destinations}
                onChange={(e) => setDestinations(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">
                Expires In (Minutes, optional)
              </label>
              <input
                type="number"
                min="1"
                value={expiresMinutes}
                onChange={(e) => setExpiresMinutes(e.target.value)}
                placeholder="No expiration"
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
              />
            </div>
            <div className="flex items-end justify-end">
              <Button type="submit">Save Policy Rule</Button>
            </div>
          </form>
        </Card>
      )}

      {pendingApprovals.length > 0 && (
        <Card className="border-[#F4A340]/50">
          <div className="flex items-center gap-2 mb-3">
            <ShieldAlert className="w-4 h-4 text-[#F4A340]" />
            <h3 className="text-sm font-semibold text-[#102D3A]">
              Pending User Approvals ({pendingApprovals.length})
            </h3>
          </div>
          <div className="space-y-2.5">
            {pendingApprovals.map((req) => (
              <div
                key={req.id}
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-3 rounded-xl bg-[#F4FBFD] border border-[#D7F0F3]"
              >
                <div className="text-xs">
                  <p className="font-semibold text-[#102D3A]">
                    {agentNameById[req.agent_id] || `Agent #${req.agent_id}`} requested{' '}
                    <span className="font-mono">{req.operation}</span> on{' '}
                    <span className="font-mono">{req.resource_id}</span>
                  </p>
                  <p className="text-[#64808C]">
                    Purpose: {req.purpose} · Sensitivity: {req.sensitivity} · Destination: {req.destination}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <Button variant="primary" onClick={() => handleApprovalDecision(req.id, 'approve')}>
                    <CheckCircle2 className="w-4 h-4" />
                    Approve
                  </Button>
                  <Button variant="danger" onClick={() => handleApprovalDecision(req.id, 'deny')}>
                    <XCircle className="w-4 h-4" />
                    Deny
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </Card>
      )}

      <Card>
        <h3 className="text-sm font-semibold text-[#102D3A] mb-3">Deterministic Policy Evaluator</h3>
        <form onSubmit={handleEvaluate} className="grid grid-cols-2 md:grid-cols-4 gap-3">
          <select
            value={evalAgentId}
            onChange={(e) => setEvalAgentId(e.target.value)}
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
          >
            {agents.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </select>
          <select
            value={evalType}
            onChange={(e) => setEvalType(e.target.value)}
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
          >
            <option value="email">email</option>
            <option value="file">file</option>
            <option value="calendar">calendar</option>
          </select>
          <input
            type="text"
            value={evalResourceId}
            onChange={(e) => setEvalResourceId(e.target.value)}
            placeholder="resource_id"
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
          />
          <input
            type="text"
            value={evalCategory}
            onChange={(e) => setEvalCategory(e.target.value)}
            placeholder="category"
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
          />
          <select
            value={evalSensitivity}
            onChange={(e) => setEvalSensitivity(e.target.value)}
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
          >
            <option value="public">public</option>
            <option value="internal">internal</option>
            <option value="confidential">confidential</option>
            <option value="restricted">restricted</option>
          </select>
          <select
            value={evalOp}
            onChange={(e) => setEvalOp(e.target.value)}
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
          >
            <option value="read">read</option>
            <option value="write">write</option>
            <option value="share">share</option>
          </select>
          <input
            type="text"
            value={evalPurpose}
            onChange={(e) => setEvalPurpose(e.target.value)}
            placeholder="purpose"
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
          />
          <Button type="submit">Evaluate Access</Button>
        </form>

        {evalTrace && (
          <div className="mt-4 p-3.5 rounded-xl bg-[#F4FBFD] border border-[#D7F0F3] flex items-start justify-between gap-3">
            <div className="text-xs">
              <p className="font-semibold text-[#102D3A]">{evalTrace.reason}</p>
              {evalTrace.allowed_fields?.length > 0 && (
                <p className="mt-1 text-[#64808C]">
                  Permitted fields: {evalTrace.allowed_fields.join(', ')}
                </p>
              )}
            </div>
            <Badge
              variant={
                evalTrace.decision === 'ALLOW'
                  ? 'success'
                  : evalTrace.decision === 'REQUIRE_APPROVAL'
                  ? 'warning'
                  : 'danger'
              }
            >
              {evalTrace.decision}
            </Badge>
          </div>
        )}
      </Card>

      {rules.length === 0 ? (
        <EmptyState title="No permission rules configured" description="All agent access is denied by default." />
      ) : (
        <Card>
          <div className="flex items-center gap-2 mb-4">
            <KeyRound className="w-4 h-4 text-[#00D9E8]" />
            <h3 className="text-sm font-semibold text-[#102D3A]">Active & Historical Policy Rules</h3>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#D7F0F3] text-[#64808C]">
                  <th className="py-2 pr-3">Rule</th>
                  <th className="py-2 pr-3">Agent</th>
                  <th className="py-2 pr-3">Resource</th>
                  <th className="py-2 pr-3">Sensitivity</th>
                  <th className="py-2 pr-3">Purpose</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#D7F0F3]">
                {rules.map((rule) => {
                  const expired = rule.expires_at && new Date(rule.expires_at) <= new Date();
                  const active = rule.is_active && !rule.revoked_at && !expired;
                  return (
                    <tr key={rule.id}>
                      <td className="py-2.5 pr-3 font-medium">
                        #{rule.id}{' '}
                        <Badge variant={rule.effect === 'ALLOW' ? 'success' : rule.effect === 'DENY' ? 'danger' : 'warning'}>
                          {rule.effect}
                        </Badge>
                      </td>
                      <td className="py-2.5 pr-3">{agentNameById[rule.agent_id] || `#${rule.agent_id}`}</td>
                      <td className="py-2.5 pr-3 font-mono">
                        {rule.resource_type}:{rule.resource_pattern}
                      </td>
                      <td className="py-2.5 pr-3">≤ {rule.max_sensitivity}</td>
                      <td className="py-2.5 pr-3">{rule.purpose}</td>
                      <td className="py-2.5 pr-3">
                        <Badge variant={active ? 'success' : 'neutral'}>
                          {rule.revoked_at ? 'Revoked' : expired ? 'Expired' : active ? 'Active' : 'Inactive'}
                        </Badge>
                      </td>
                      <td className="py-2.5 text-right">
                        {active && (
                          <Button variant="secondary" onClick={() => setRevokeRuleTarget(rule)}>
                            Revoke
                          </Button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      <ConfirmModal
        open={Boolean(revokeRuleTarget)}
        title="Revoke Permission Rule"
        message={`Revoke rule #${revokeRuleTarget?.id} (${revokeRuleTarget?.resource_type}:${revokeRuleTarget?.resource_pattern})? Subsequent access attempts will be denied immediately.`}
        confirmLabel="Revoke Rule"
        onConfirm={handleConfirmRevoke}
        onCancel={() => setRevokeRuleTarget(null)}
      />
    </div>
  );
}
