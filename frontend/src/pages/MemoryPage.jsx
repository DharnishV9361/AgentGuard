import { useCallback, useEffect, useState } from 'react';
import { Database, Info, Plus, Search, Trash2 } from 'lucide-react';
import { api } from '../api/client';
import { Badge, Button, Card } from '../components/ui/Primitives';
import {
  ConfirmModal,
  EmptyState,
  ErrorState,
  LoadingState,
} from '../components/ui/StateViews';

export function MemoryPage() {
  const [memories, setMemories] = useState([]);
  const [deletions, setDeletions] = useState([]);
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [banner, setBanner] = useState(null);

  // Add memory form
  const [showCreate, setShowCreate] = useState(false);
  const [sourceDataId, setSourceDataId] = useState('email:college/cs401_midterm');
  const [sourceType, setSourceType] = useState('email');
  const [category, setCategory] = useState('college');
  const [sensitivity, setSensitivity] = useState('internal');
  const [content, setContent] = useState('');
  const [parentId, setParentId] = useState('');

  // Forget confirmation modal
  const [forgetTarget, setForgetTarget] = useState(null);
  const [cascadeDelete, setCascadeDelete] = useState(true);

  const loadAll = useCallback(async (query = '') => {
    setLoading(true);
    setError('');
    try {
      const [memList, delList] = await Promise.all([
        api.listMemories(query),
        api.listMemoryDeletions(),
      ]);
      setMemories(memList);
      setDeletions(delList);
    } catch (err) {
      setError(err.message || 'Failed to load memories.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll('');
  }, [loadAll]);

  const handleSearch = (e) => {
    e.preventDefault();
    loadAll(search);
  };

  const handleCreate = async (e) => {
    e.preventDefault();
    setBanner(null);
    try {
      await api.createMemory({
        source_data_id: sourceDataId,
        source_type: sourceType,
        category,
        sensitivity,
        content,
        parent_memory_id: parentId ? Number(parentId) : null,
      });
      setShowCreate(false);
      setContent('');
      setParentId('');
      setBanner({ type: 'success', text: 'Stored new tracked memory record.' });
      await loadAll(search);
    } catch (err) {
      setBanner({ type: 'error', text: err.message });
    }
  };

  const handleConfirmForget = async () => {
    if (!forgetTarget) return;
    try {
      const res = await api.forgetMemory(forgetTarget.id, cascadeDelete);
      setForgetTarget(null);
      setBanner({
        type: 'success',
        text: `Deleted ${res.removed_records_count} managed record(s), ${res.removed_vectors_count} vector(s), invalidated ${res.invalidated_dependents_count} dependent(s). ${res.external_provider_notice}`,
      });
      await loadAll(search);
    } catch (err) {
      setBanner({ type: 'error', text: err.message });
      setForgetTarget(null);
    }
  };

  if (loading) return <LoadingState message="Loading managed memories & dependency lineage..." />;
  if (error) return <ErrorState message={error} onRetry={() => loadAll(search)} />;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-[#102D3A]">Selective Forgetting &amp; Memory Management</h2>
          <p className="text-sm text-[#64808C]">
            Inspect memory lineage, search stored items, and selectively erase managed records and dependencies.
          </p>
        </div>
        <Button onClick={() => setShowCreate((v) => !v)}>
          <Plus className="w-4 h-4" />
          {showCreate ? 'Close Form' : 'Store Memory'}
        </Button>
      </div>

      <div className="p-3.5 rounded-xl bg-[#B9F4F7]/35 border border-[#56DCE9] flex items-start gap-2.5 text-xs text-[#102D3A]">
        <Info className="w-4 h-4 text-[#00A8B5] shrink-0 mt-0.5" />
        <span>
          <strong>Deletion Scope Transparency:</strong> Selective forgetting deletes records and vector entries from AgentGuard-managed storage and cascades invalidation/deletion to tracked dependents. AgentGuard never claims remote erasure over copies previously sent to external third-party LLM providers.
        </span>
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
          <h3 className="text-sm font-semibold text-[#102D3A] mb-4">Add Managed Memory Record</h3>
          <form onSubmit={handleCreate} className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <input
              type="text"
              required
              value={sourceDataId}
              onChange={(e) => setSourceDataId(e.target.value)}
              placeholder="Source Data ID"
              className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
            />
            <select
              value={sourceType}
              onChange={(e) => setSourceType(e.target.value)}
              className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
            >
              <option value="email">email</option>
              <option value="file">file</option>
              <option value="calendar">calendar</option>
              <option value="conversation">conversation</option>
              <option value="derived">derived</option>
            </select>
            <input
              type="text"
              required
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              placeholder="Category"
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
            </select>
            <select
              value={parentId}
              onChange={(e) => setParentId(e.target.value)}
              className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white md:col-span-2"
            >
              <option value="">No parent memory (root record)</option>
              {memories.map((m) => (
                <option key={m.id} value={m.id}>
                  Parent #{m.id} ({m.memory_key}): {m.content.slice(0, 50)}
                </option>
              ))}
            </select>
            <textarea
              rows={2}
              required
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder="Memory content..."
              className="px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs md:col-span-2"
            />
            <div className="md:col-span-2 flex justify-end">
              <Button type="submit">Save Memory</Button>
            </div>
          </form>
        </Card>
      )}

      <Card>
        <form onSubmit={handleSearch} className="flex gap-2">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-[#64808C] absolute left-3 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search memories by content, source, category, or key..."
              className="w-full pl-9 pr-3 py-2 rounded-lg border border-[#D7F0F3] text-xs"
            />
          </div>
          <Button type="submit" variant="secondary">
            Search
          </Button>
        </form>
      </Card>

      {memories.length === 0 ? (
        <EmptyState title="No stored memories found" description="Create a memory record or adjust your search filter." />
      ) : (
        <Card>
          <div className="flex items-center gap-2 mb-4">
            <Database className="w-4 h-4 text-[#00D9E8]" />
            <h3 className="text-sm font-semibold text-[#102D3A]">Stored Memory Records ({memories.length})</h3>
          </div>
          <div className="space-y-3">
            {memories.map((mem) => (
              <div
                key={mem.id}
                className="p-3.5 rounded-xl bg-[#F4FBFD] border border-[#D7F0F3] flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="space-y-1 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-semibold text-[#102D3A]">{mem.memory_key}</span>
                    <Badge variant="cyan">{mem.source_type}</Badge>
                    <Badge variant={mem.status === 'active' ? 'success' : 'warning'}>{mem.status}</Badge>
                    <Badge variant="neutral">{mem.category} / {mem.sensitivity}</Badge>
                    {mem.parent_memory_id && (
                      <Badge variant="warning">Derived from #{mem.parent_memory_id}</Badge>
                    )}
                  </div>
                  <p className="text-[#102D3A]">{mem.content}</p>
                  <p className="text-[11px] text-[#64808C]">
                    Source: <span className="font-mono">{mem.source_data_id}</span> · Vector:{' '}
                    <span className="font-mono">{mem.vector_id || 'none'}</span>
                  </p>
                </div>
                <Button variant="danger" onClick={() => setForgetTarget(mem)}>
                  <Trash2 className="w-4 h-4" />
                  Forget
                </Button>
              </div>
            ))}
          </div>
        </Card>
      )}

      <Card>
        <h3 className="text-sm font-semibold text-[#102D3A] mb-3">
          Deletion History ({deletions.length})
        </h3>
        {deletions.length === 0 ? (
          <p className="text-xs text-[#64808C]">No selective forgetting operations recorded yet.</p>
        ) : (
          <div className="space-y-2.5">
            {deletions.map((d) => (
              <div key={d.id} className="p-3 rounded-xl bg-[#F4FBFD] border border-[#D7F0F3] text-xs space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-semibold text-[#102D3A]">{d.memory_key}</span>
                  <Badge variant="cyan">{d.deletion_scope}</Badge>
                </div>
                <p className="text-[#102D3A]">
                  Removed {d.removed_records_count} record(s), {d.removed_vectors_count} vector(s), invalidated {d.invalidated_dependents_count} dependent(s).
                </p>
                <p className="text-[#64808C]">{d.external_provider_notice}</p>
              </div>
            ))}
          </div>
        )}
      </Card>

      <ConfirmModal
        open={Boolean(forgetTarget)}
        title="Confirm Selective Forgetting"
        message={`Erase '${forgetTarget?.memory_key}' from AgentGuard-managed storage? Dependent derived memories will also be ${
          cascadeDelete ? 'deleted' : 'invalidated'
        }. External third-party LLM copies cannot be remotely verified.`}
        confirmLabel="Erase Managed Memory"
        onConfirm={handleConfirmForget}
        onCancel={() => setForgetTarget(null)}
      >
        <label className="inline-flex items-center gap-2 text-xs text-[#102D3A] bg-[#F4FBFD] p-2.5 rounded-lg border border-[#D7F0F3] w-full">
          <input
            type="checkbox"
            checked={cascadeDelete}
            onChange={(e) => setCascadeDelete(e.target.checked)}
          />
          Cascade delete dependent derived records (uncheck to invalidate instead)
        </label>
      </ConfirmModal>
    </div>
  );
}
