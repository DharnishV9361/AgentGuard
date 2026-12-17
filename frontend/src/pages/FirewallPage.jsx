import { useCallback, useEffect, useState } from 'react';
import { Plus, Shield, ShieldBan } from 'lucide-react';
import { api } from '../api/client';
import { Badge, Button, Card } from '../components/ui/Primitives';
import { EmptyState, ErrorState, LoadingState } from '../components/ui/StateViews';

export function FirewallPage() {
  const [agents, setAgents] = useState([]);
  const [rules, setRules] = useState([]);
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [banner, setBanner] = useState(null);

  // New Flow Rule
  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState('');
  const [sensitivity, setSensitivity] = useState('confidential');
  const [category, setCategory] = useState('*');
  const [destination, setDestination] = useState('external_webhook');
  const [action, setAction] = useState('BLOCK');
  const [description, setDescription] = useState('');

  // Outbound Test Form
  const [testAgentId, setTestAgentId] = useState('');
  const [testDataId, setTestDataId] = useState('file:work/project_roadmap.docx');
  const [testSens, setTestSens] = useState('confidential');
  const [testCat, setTestCat] = useState('work');
  const [testDest, setTestDest] = useState('external_webhook');
  const [testResult, setTestResult] = useState(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [agentList, ruleList, eventList] = await Promise.all([
        api.listAgents(),
        api.listFlowRules(),
        api.listFlowEvents(),
      ]);
      setAgents(agentList);
      setRules(ruleList);
      setEvents(eventList);
      if (agentList.length > 0) {
        setTestAgentId((prev) => prev || String(agentList[0].id));
      }
    } catch (err) {
      setError(err.message || 'Failed to load Flow Firewall state.');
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
      await api.createFlowRule({
        name,
        source_sensitivity: sensitivity,
        source_category: category,
        destination,
        action,
        description,
      });
      setShowCreate(false);
      setName('');
      setDescription('');
      setBanner({ type: 'success', text: 'Information Flow Firewall rule added.' });
      await loadAll();
    } catch (err) {
      setBanner({ type: 'error', text: err.message });
    }
  };

  const handleTestFlow = async (e) => {
    e.preventDefault();
    setTestResult(null);
    try {
      const res = await api.evaluateFlow({
        agent_id: Number(testAgentId),
        source_data_id: testDataId,
        source_sensitivity: testSens,
        source_category: testCat,
        destination: testDest,
        tool_name: 'outbound_gateway',
      });
      setTestResult(res);
      await loadAll();
    } catch (err) {
      setBanner({ type: 'error', text: err.message });
    }
  };

  if (loading) return <LoadingState message="Loading Information Flow Firewall..." />;
  if (error) return <ErrorState message={error} onRetry={loadAll} />;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-[#102D3A]">Information Flow Firewall</h2>
          <p className="text-sm text-[#64808C]">
            Intercept outbound tool operations and prevent sensitive data from reaching prohibited destinations.
          </p>
        </div>
        <Button onClick={() => setShowCreate((v) => !v)}>
          <Plus className="w-4 h-4" />
          {showCreate ? 'Close Form' : 'New Flow Rule'}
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
          <h3 className="text-sm font-semibold text-[#102D3A] mb-4">Create Flow Rule</h3>
          <form onSubmit={handleCreateRule} className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <input
              type="text"
              required
              placeholder="Rule name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
            />
            <select
              value={sensitivity}
              onChange={(e) => setSensitivity(e.target.value)}
              className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
            >
              <option value="public">public</option>
              <option value="internal">internal</option>
              <option value="confidential">confidential</option>
              <option value="restricted">restricted</option>
              <option value="*">* (any)</option>
            </select>
            <input
              type="text"
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              placeholder="Category (e.g. personal or *)"
              className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
            />
            <input
              type="text"
              required
              value={destination}
              onChange={(e) => setDestination(e.target.value)}
              placeholder="Destination (e.g. external_webhook)"
              className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
            />
            <select
              value={action}
              onChange={(e) => setAction(e.target.value)}
              className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
            >
              <option value="BLOCK">BLOCK</option>
              <option value="ALLOW">ALLOW</option>
            </select>
            <input
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Description"
              className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
            />
            <div className="md:col-span-3 flex justify-end">
              <Button type="submit">Save Flow Rule</Button>
            </div>
          </form>
        </Card>
      )}

      <Card>
        <h3 className="text-sm font-semibold text-[#102D3A] mb-3">
          Intercept Outbound Transfer Check
        </h3>
        <form onSubmit={handleTestFlow} className="grid grid-cols-1 md:grid-cols-6 gap-3">
          <select
            value={testAgentId}
            onChange={(e) => setTestAgentId(e.target.value)}
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
          >
            {agents.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </select>
          <input
            type="text"
            value={testDataId}
            onChange={(e) => setTestDataId(e.target.value)}
            placeholder="source_data_id"
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
          />
          <select
            value={testSens}
            onChange={(e) => setTestSens(e.target.value)}
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
          >
            <option value="public">public</option>
            <option value="internal">internal</option>
            <option value="confidential">confidential</option>
            <option value="restricted">restricted</option>
          </select>
          <input
            type="text"
            value={testCat}
            onChange={(e) => setTestCat(e.target.value)}
            placeholder="category"
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
          />
          <input
            type="text"
            value={testDest}
            onChange={(e) => setTestDest(e.target.value)}
            placeholder="destination"
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
          />
          <Button type="submit">Check Outbound Flow</Button>
        </form>

        {testResult && (
          <div className="mt-4 p-3.5 rounded-xl bg-[#F4FBFD] border border-[#D7F0F3] flex items-center justify-between gap-3 text-xs">
            <span className="text-[#102D3A] font-medium">{testResult.reason}</span>
            <Badge variant={testResult.decision === 'ALLOW' ? 'success' : 'danger'}>
              {testResult.decision}
            </Badge>
          </div>
        )}
      </Card>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card>
          <div className="flex items-center gap-2 mb-3">
            <Shield className="w-4 h-4 text-[#00D9E8]" />
            <h3 className="text-sm font-semibold text-[#102D3A]">Active Flow Rules ({rules.length})</h3>
          </div>
          {rules.length === 0 ? (
            <EmptyState title="No flow rules configured" />
          ) : (
            <div className="space-y-2.5">
              {rules.map((r) => (
                <div key={r.id} className="p-3 rounded-xl bg-[#F4FBFD] border border-[#D7F0F3] text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-[#102D3A]">{r.name}</span>
                    <Badge variant={r.action === 'BLOCK' ? 'danger' : 'success'}>{r.action}</Badge>
                  </div>
                  <p className="mt-1 text-[#64808C]">
                    Sensitivity: {r.source_sensitivity} · Category: {r.source_category} → {r.destination}
                  </p>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card>
          <div className="flex items-center gap-2 mb-3">
            <ShieldBan className="w-4 h-4 text-[#E85D75]" />
            <h3 className="text-sm font-semibold text-[#102D3A]">Intercepted Flow Events ({events.length})</h3>
          </div>
          {events.length === 0 ? (
            <EmptyState title="No outbound flow events yet" description="Run a flow check or Scenario C to inspect firewall enforcement." />
          ) : (
            <div className="space-y-2.5 max-h-96 overflow-y-auto">
              {events.map((ev) => (
                <div key={ev.id} className="p-3 rounded-xl bg-[#F4FBFD] border border-[#D7F0F3] text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold text-[#102D3A]">
                      {ev.source_data_id} → {ev.destination}
                    </span>
                    <Badge variant={ev.decision === 'ALLOW' ? 'success' : 'danger'}>
                      {ev.decision}
                    </Badge>
                  </div>
                  <p className="mt-1 text-[#64808C]">{ev.reason}</p>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
