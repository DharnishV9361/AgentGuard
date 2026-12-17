import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Bot,
  Clock,
  KeyRound,
  RefreshCw,
  ShieldBan,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../api/client';
import { Badge, Button, Card, StatCard } from '../components/ui/Primitives';
import { EmptyState, ErrorState, LoadingState } from '../components/ui/StateViews';

export function OverviewPage({ backendHealth }) {
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadSummary = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await api.dashboardSummary();
      setSummary(data);
    } catch (err) {
      setError(err.message || 'Failed to fetch dashboard telemetry.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSummary();
  }, [loadSummary]);

  if (loading) return <LoadingState message="Connecting to AgentGuard Security Kernel..." />;
  if (error) return <ErrorState message={error} onRetry={loadSummary} />;
  if (!summary) return <EmptyState title="No telemetry available" />;

  const allowDenyChart = [
    { name: 'Allowed', value: summary.allowed_vs_denied.allowed, color: '#16A085' },
    { name: 'Denied / Blocked', value: summary.allowed_vs_denied.denied, color: '#E85D75' },
  ];

  const hasDecisionData = allowDenyChart.some((d) => d.value > 0);
  const hasCategoryData = summary.access_by_category.length > 0;
  const hasActivitySeries = summary.activity_over_time.length > 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-[#102D3A]">Security Overview</h2>
          <p className="text-sm text-[#64808C]">
            Real-time telemetry from the deterministic backend Security Kernel.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant={backendHealth?.database === 'connected' ? 'success' : 'warning'}>
            SQLite: {backendHealth?.database || 'unknown'}
          </Badge>
          <Button variant="secondary" onClick={loadSummary}>
            <RefreshCw className="w-4 h-4" />
            Refresh
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatCard
          label="Total AI Agents"
          value={summary.total_agents}
          hint={`${summary.active_agents} active`}
          icon={Bot}
          tone="cyan"
        />
        <StatCard
          label="Active Permissions"
          value={summary.active_permissions}
          hint="Non-expired, non-revoked"
          icon={KeyRound}
          tone="success"
        />
        <StatCard
          label="Blocked Actions"
          value={summary.blocked_actions}
          hint={`${summary.security_alerts} security alerts`}
          icon={ShieldBan}
          tone="danger"
        />
        <StatCard
          label="Pending Approvals"
          value={summary.pending_approvals}
          hint={`${summary.total_data_access_events} total access events`}
          icon={Clock}
          tone="warning"
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card>
          <h3 className="text-sm font-semibold text-[#102D3A]">Allowed vs Denied Requests</h3>
          <p className="text-xs text-[#64808C] mb-4">
            Derived strictly from persisted AuditLog &amp; FlowEvent records.
          </p>
          {hasDecisionData ? (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={allowDenyChart}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={52}
                    outerRadius={80}
                    paddingAngle={4}
                  >
                    {allowDenyChart.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-56 flex items-center justify-center text-xs text-[#64808C] bg-[#F4FBFD] rounded-xl border border-dashed border-[#D7F0F3] px-4 text-center">
              No agent access evaluations recorded yet. Execute an agent task to populate real counts.
            </div>
          )}
        </Card>

        <Card>
          <h3 className="text-sm font-semibold text-[#102D3A]">Security Incident Trends</h3>
          <p className="text-xs text-[#64808C] mb-4">
            Policy denials, flow firewall blocks, and prompt injection alerts.
          </p>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={summary.incident_trends}>
                <CartesianGrid strokeDasharray="3 3" stroke="#D7F0F3" />
                <XAxis dataKey="type" tick={{ fontSize: 12, fill: '#64808C' }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: '#64808C' }} />
                <Tooltip />
                <Bar dataKey="count" fill="#00D9E8" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card>
          <h3 className="text-sm font-semibold text-[#102D3A]">Data Access by Category</h3>
          <p className="text-xs text-[#64808C] mb-4">
            Tracked across provenance nodes created during agent tool operations.
          </p>
          {hasCategoryData ? (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={summary.access_by_category}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#D7F0F3" />
                  <XAxis dataKey="category" tick={{ fontSize: 12, fill: '#64808C' }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: '#64808C' }} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#56DCE9" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-56 flex items-center justify-center text-xs text-[#64808C] bg-[#F4FBFD] rounded-xl border border-dashed border-[#D7F0F3] px-4 text-center">
              No categorized data accesses recorded yet.
            </div>
          )}
        </Card>

        <Card>
          <h3 className="text-sm font-semibold text-[#102D3A]">Agent Activity Over Time</h3>
          <p className="text-xs text-[#64808C] mb-4">
            Allowed vs denied events grouped by recent audit intervals.
          </p>
          {hasActivitySeries ? (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={summary.activity_over_time}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#D7F0F3" />
                  <XAxis dataKey="label" tick={{ fontSize: 11, fill: '#64808C' }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#64808C' }} />
                  <Tooltip />
                  <Area type="monotone" dataKey="allowed" stroke="#16A085" fill="#B9F4F7" />
                  <Area type="monotone" dataKey="denied" stroke="#E85D75" fill="#E85D75" fillOpacity={0.2} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-56 flex items-center justify-center text-xs text-[#64808C] bg-[#F4FBFD] rounded-xl border border-dashed border-[#D7F0F3] px-4 text-center">
              Activity timeline will appear once operations are logged.
            </div>
          )}
        </Card>
      </div>

      <Card>
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-[#00D9E8]" />
            <h3 className="text-sm font-semibold text-[#102D3A]">Recent Security Activity</h3>
          </div>
          <span className="text-xs text-[#64808C]">Latest 10 backend audit records</span>
        </div>
        {summary.recent_activity.length === 0 ? (
          <div className="py-8 text-center text-xs text-[#64808C]">
            No recent activity events yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#D7F0F3] text-[#64808C]">
                  <th className="py-2 pr-4 font-medium">Event</th>
                  <th className="py-2 pr-4 font-medium">Decision</th>
                  <th className="py-2 pr-4 font-medium">Resource</th>
                  <th className="py-2 pr-4 font-medium">Reason</th>
                  <th className="py-2 font-medium">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#D7F0F3]">
                {summary.recent_activity.map((item) => (
                  <tr key={item.id}>
                    <td className="py-2.5 pr-4 font-medium text-[#102D3A]">{item.event_type}</td>
                    <td className="py-2.5 pr-4">
                      <Badge
                        variant={
                          item.decision === 'ALLOW'
                            ? 'success'
                            : item.decision === 'DENY' || item.decision === 'BLOCK'
                            ? 'danger'
                            : 'cyan'
                        }
                      >
                        {item.decision}
                      </Badge>
                    </td>
                    <td className="py-2.5 pr-4 text-[#64808C] font-mono">{item.resource || '-'}</td>
                    <td className="py-2.5 pr-4 text-[#102D3A]">{item.reason}</td>
                    <td className="py-2.5 text-[#64808C] whitespace-nowrap">
                      {new Date(item.created_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
