import { useCallback, useEffect, useState } from 'react';
import { FileText, Play, RefreshCw } from 'lucide-react';
import { api } from '../api/client';
import { Badge, Button, Card } from '../components/ui/Primitives';
import { EmptyState, ErrorState, LoadingState } from '../components/ui/StateViews';

export function AuditLogsPage() {
  const [agents, setAgents] = useState([]);
  const [logs, setLogs] = useState({ total: 0, items: [] });
  const [scenarios, setScenarios] = useState([]);
  const [scenarioResult, setScenarioResult] = useState(null);
  const [runningKey, setRunningKey] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  // Filters
  const [agentId, setAgentId] = useState('');
  const [eventType, setEventType] = useState('');
  const [severity, setSeverity] = useState('');
  const [decision, setDecision] = useState('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');

  const loadData = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [agentList, auditData, scenarioList] = await Promise.all([
        api.listAgents(),
        api.listAuditLogs({
          agent_id: agentId,
          event_type: eventType,
          severity,
          decision,
          start_date: startDate,
          end_date: endDate,
        }),
        api.listScenarios(),
      ]);
      setAgents(agentList);
      setLogs(auditData);
      setScenarios(scenarioList);
    } catch (err) {
      setError(err.message || 'Failed to load audit logs.');
    } finally {
      setLoading(false);
    }
  }, [agentId, eventType, severity, decision, startDate, endDate]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleRunScenario = async (key) => {
    setRunningKey(key);
    try {
      const res = await api.runScenario(key);
      setScenarioResult(res);
      await loadData();
    } catch (err) {
      setError(err.message);
    } finally {
      setRunningKey('');
    }
  };

  if (loading) return <LoadingState message="Loading append-only audit logs..." />;
  if (error) return <ErrorState message={error} onRetry={loadData} />;

  const agentNames = Object.fromEntries(agents.map((a) => [a.id, a.name]));

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-[#102D3A]">Audit Logs &amp; Security Demonstrations</h2>
          <p className="text-sm text-[#64808C]">
            Append-only, secret-redacted audit records and live Scenario A–H verification runs.
          </p>
        </div>
        <Button variant="secondary" onClick={loadData}>
          <RefreshCw className="w-4 h-4" />
          Refresh
        </Button>
      </div>

      <Card>
        <h3 className="text-sm font-semibold text-[#102D3A] mb-3">
          Live Security Scenarios (A–H)
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
          {scenarios.map((s) => (
            <div key={s.key} className="p-3 rounded-xl bg-[#F4FBFD] border border-[#D7F0F3] flex flex-col justify-between gap-2">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-bold text-[#102D3A]">{s.title}</span>
                  <Badge variant="cyan">{s.expected_outcome}</Badge>
                </div>
                <p className="mt-1 text-[11px] text-[#64808C]">{s.description}</p>
              </div>
              <Button
                variant="secondary"
                disabled={runningKey === s.key}
                onClick={() => handleRunScenario(s.key)}
                className="w-full"
              >
                <Play className="w-3.5 h-3.5" />
                {runningKey === s.key ? 'Running...' : `Run Scenario ${s.key}`}
              </Button>
            </div>
          ))}
        </div>

        {scenarioResult && (
          <div className="mt-4 p-4 rounded-xl bg-white border border-[#56DCE9] text-xs space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="font-bold text-[#102D3A]">{scenarioResult.title}</span>
              <Badge variant={scenarioResult.passed ? 'success' : 'danger'}>
                {scenarioResult.passed ? `PASS (${scenarioResult.actual_outcome})` : `FAIL (${scenarioResult.actual_outcome})`}
              </Badge>
            </div>
            <p className="text-[#102D3A]">{scenarioResult.summary}</p>
            <p className="text-[#64808C]">
              Audit events recorded: {scenarioResult.audit_events_created.length}
            </p>
          </div>
        )}
      </Card>

      <Card>
        <div className="grid grid-cols-2 md:grid-cols-6 gap-3">
          <select
            value={agentId}
            onChange={(e) => setAgentId(e.target.value)}
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
          >
            <option value="">All Agents</option>
            {agents.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </select>
          <select
            value={eventType}
            onChange={(e) => setEventType(e.target.value)}
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
          >
            <option value="">All Event Types</option>
            <option value="access_decision">access_decision</option>
            <option value="tool_execution">tool_execution</option>
            <option value="flow_block">flow_block</option>
            <option value="data_transfer">data_transfer</option>
            <option value="prompt_injection">prompt_injection</option>
            <option value="approval">approval</option>
            <option value="permission_change">permission_change</option>
            <option value="memory_deletion">memory_deletion</option>
            <option value="auth">auth</option>
          </select>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
          >
            <option value="">All Severities</option>
            <option value="info">info</option>
            <option value="warning">warning</option>
            <option value="high">high</option>
            <option value="critical">critical</option>
          </select>
          <select
            value={decision}
            onChange={(e) => setDecision(e.target.value)}
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
          >
            <option value="">All Decisions</option>
            <option value="ALLOW">ALLOW</option>
            <option value="DENY">DENY</option>
            <option value="BLOCK">BLOCK</option>
            <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
          </select>
          <input
            type="date"
            value={startDate}
            onChange={(e) => setStartDate(e.target.value)}
            aria-label="Start date"
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
          />
          <input
            type="date"
            value={endDate}
            onChange={(e) => setEndDate(e.target.value)}
            aria-label="End date"
            className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
          />
        </div>
      </Card>

      {logs.items.length === 0 ? (
        <EmptyState title="No matching audit events" description="Adjust filters or run a demonstration scenario above." />
      ) : (
        <Card>
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <FileText className="w-4 h-4 text-[#00D9E8]" />
              <h3 className="text-sm font-semibold text-[#102D3A]">
                Append-Only Audit Trail ({logs.total} total)
              </h3>
            </div>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#D7F0F3] text-[#64808C]">
                  <th className="py-2 pr-3">Event</th>
                  <th className="py-2 pr-3">Agent</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Decision</th>
                  <th className="py-2 pr-3">Resource</th>
                  <th className="py-2 pr-3">Explanation</th>
                  <th className="py-2">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#D7F0F3]">
                {logs.items.map((row) => (
                  <tr key={row.id}>
                    <td className="py-2.5 pr-3 font-medium text-[#102D3A]">{row.event_type}</td>
                    <td className="py-2.5 pr-3">{row.agent_id ? agentNames[row.agent_id] || `#${row.agent_id}` : 'System'}</td>
                    <td className="py-2.5 pr-3">
                      <Badge variant={row.severity === 'critical' || row.severity === 'high' ? 'danger' : row.severity === 'warning' ? 'warning' : 'neutral'}>
                        {row.severity}
                      </Badge>
                    </td>
                    <td className="py-2.5 pr-3">
                      <Badge variant={row.decision === 'ALLOW' ? 'success' : row.decision === 'DENY' || row.decision === 'BLOCK' ? 'danger' : 'cyan'}>
                        {row.decision}
                      </Badge>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[#64808C]">{row.resource || '-'}</td>
                    <td className="py-2.5 pr-3 text-[#102D3A] max-w-md">{row.reason}</td>
                    <td className="py-2.5 text-[#64808C] whitespace-nowrap">
                      {new Date(row.created_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
