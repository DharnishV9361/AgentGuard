import { useCallback, useEffect, useState } from 'react';
import { ArrowRight, GitBranch, RefreshCw } from 'lucide-react';
import { api } from '../api/client';
import { Badge, Button, Card } from '../components/ui/Primitives';
import { EmptyState, ErrorState, LoadingState } from '../components/ui/StateViews';

const COLUMN_X = {
  source_data: 40,
  derived_data: 310,
  outbound_payload: 580,
};

export function ProvenancePage() {
  const [graph, setGraph] = useState({ nodes: [], edges: [] });
  const [selectedNode, setSelectedNode] = useState(null);
  const [lineage, setLineage] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadGraph = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await api.provenanceGraph();
      setGraph(data);
      if (data.nodes.length > 0) {
        setSelectedNode((prev) => prev || data.nodes[0]);
      }
    } catch (err) {
      setError(err.message || 'Failed to load data provenance graph.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadGraph();
  }, [loadGraph]);

  useEffect(() => {
    if (!selectedNode) {
      setLineage(null);
      return;
    }
    api
      .provenanceLineage(selectedNode.data_id)
      .then(setLineage)
      .catch(() => setLineage(null));
  }, [selectedNode]);

  if (loading) return <LoadingState message="Loading structured provenance graph..." />;
  if (error) return <ErrorState message={error} onRetry={loadGraph} />;

  const nodesByType = {
    source_data: graph.nodes.filter((n) => n.node_type === 'source_data').slice(0, 8),
    derived_data: graph.nodes.filter((n) => n.node_type === 'derived_data').slice(0, 8),
    outbound_payload: graph.nodes.filter((n) => n.node_type === 'outbound_payload').slice(0, 8),
  };

  const positioned = {};
  Object.entries(nodesByType).forEach(([type, list]) => {
    list.forEach((n, idx) => {
      positioned[n.id] = { x: COLUMN_X[type] || 40, y: 30 + idx * 68, node: n };
    });
  });

  const svgHeight = Math.max(
    260,
    ...Object.values(nodesByType).map((list) => 40 + list.length * 68)
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-[#102D3A]">Data Provenance Tracker</h2>
          <p className="text-sm text-[#64808C]">
            Structured origin, transformation, taint, and destination lineage for all accessed data.
          </p>
        </div>
        <Button variant="secondary" onClick={loadGraph}>
          <RefreshCw className="w-4 h-4" />
          Refresh Graph
        </Button>
      </div>

      {graph.nodes.length === 0 ? (
        <EmptyState
          title="No provenance lineage recorded yet"
          description="Execute an AI agent tool read or run a scenario to trace data origin and movement."
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <Card className="xl:col-span-8 overflow-x-auto">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <GitBranch className="w-4 h-4 text-[#00D9E8]" />
                <h3 className="text-sm font-semibold text-[#102D3A]">
                  Provenance Lineage Graph ({graph.nodes.length} nodes · {graph.edges.length} edges)
                </h3>
              </div>
              <div className="flex gap-2 text-[11px] text-[#64808C]">
                <span>Source Data</span>
                <span>→</span>
                <span>Agent Context</span>
                <span>→</span>
                <span>Outbound Flow</span>
              </div>
            </div>

            <svg width="790" height={svgHeight} className="bg-[#F4FBFD] rounded-xl border border-[#D7F0F3]">
              {graph.edges.map((edge) => {
                const src = positioned[edge.source_node_id];
                const dst = positioned[edge.target_node_id];
                if (!src || !dst) return null;
                const stroke =
                  edge.decision === 'ALLOW' ? '#16A085' : edge.decision === 'BLOCK' ? '#E85D75' : '#F4A340';
                return (
                  <line
                    key={edge.id}
                    x1={src.x + 190}
                    y1={src.y + 24}
                    x2={dst.x}
                    y2={dst.y + 24}
                    stroke={stroke}
                    strokeWidth="2"
                    strokeDasharray={edge.decision === 'BLOCK' ? '5 4' : undefined}
                  />
                );
              })}

              {Object.values(positioned).map(({ x, y, node }) => {
                const isSelected = selectedNode?.id === node.id;
                const tainted = (node.taint_labels || []).includes('prompt_injection_tainted');
                return (
                  <g
                    key={node.id}
                    transform={`translate(${x}, ${y})`}
                    onClick={() => setSelectedNode(node)}
                    className="cursor-pointer"
                  >
                    <rect
                      width="190"
                      height="48"
                      rx="10"
                      fill="#FFFFFF"
                      stroke={isSelected ? '#00D9E8' : tainted ? '#E85D75' : '#D7F0F3'}
                      strokeWidth={isSelected ? '2.5' : '1.5'}
                    />
                    <text x="10" y="19" fontSize="11" fontWeight="600" fill="#102D3A">
                      {node.data_id.length > 24 ? `${node.data_id.slice(0, 24)}…` : node.data_id}
                    </text>
                    <text x="10" y="36" fontSize="10" fill="#64808C">
                      {node.category} · {node.sensitivity}
                    </text>
                  </g>
                );
              })}
            </svg>
          </Card>

          <Card className="xl:col-span-4 space-y-4">
            <h3 className="text-sm font-semibold text-[#102D3A]">Node Inspector</h3>
            {selectedNode ? (
              <div className="space-y-3 text-xs">
                <div>
                  <p className="text-[#64808C]">Data Identifier</p>
                  <p className="font-mono font-semibold text-[#102D3A] break-all">{selectedNode.data_id}</p>
                </div>
                <div>
                  <p className="text-[#64808C]">Original Source</p>
                  <p className="font-mono text-[#102D3A]">{selectedNode.source}</p>
                </div>
                <div className="flex gap-2 flex-wrap">
                  <Badge variant="cyan">{selectedNode.category}</Badge>
                  <Badge variant={selectedNode.sensitivity === 'restricted' ? 'danger' : 'warning'}>
                    {selectedNode.sensitivity}
                  </Badge>
                  <Badge variant="neutral">{selectedNode.node_type}</Badge>
                </div>
                {selectedNode.taint_labels?.length > 0 && (
                  <div>
                    <p className="text-[#64808C] mb-1">Taint Labels</p>
                    <div className="flex flex-wrap gap-1">
                      {selectedNode.taint_labels.map((t) => (
                        <Badge key={t} variant={t.includes('injection') ? 'danger' : 'warning'}>
                          {t}
                        </Badge>
                      ))}
                    </div>
                  </div>
                )}
                <div>
                  <p className="text-[#64808C]">Summary</p>
                  <p className="text-[#102D3A]">{selectedNode.summary}</p>
                </div>

                {lineage && (
                  <div className="pt-3 border-t border-[#D7F0F3]">
                    <p className="font-semibold text-[#102D3A] mb-2">
                      Connected Operations ({lineage.edges.length})
                    </p>
                    <div className="space-y-2 max-h-48 overflow-y-auto">
                      {lineage.edges.map((e) => (
                        <div
                          key={e.id}
                          className="p-2 rounded-lg bg-[#F4FBFD] border border-[#D7F0F3] flex items-center justify-between"
                        >
                          <div className="flex items-center gap-1.5">
                            <span className="font-mono">{e.tool_name}</span>
                            <ArrowRight className="w-3 h-3 text-[#64808C]" />
                            <span>{e.destination}</span>
                          </div>
                          <Badge variant={e.decision === 'ALLOW' ? 'success' : 'danger'}>
                            {e.decision}
                          </Badge>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <p className="text-xs text-[#64808C]">Select a node in the graph to inspect lineage.</p>
            )}
          </Card>
        </div>
      )}
    </div>
  );
}
