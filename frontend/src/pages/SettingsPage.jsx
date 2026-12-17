import { useCallback, useEffect, useState } from 'react';
import { Save, Settings as SettingsIcon } from 'lucide-react';
import { api } from '../api/client';
import { Badge, Button, Card } from '../components/ui/Primitives';
import { ErrorState, LoadingState } from '../components/ui/StateViews';

export function SettingsPage() {
  const [settings, setSettings] = useState(null);
  const [prefs, setPrefs] = useState({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [savedMsg, setSavedMsg] = useState('');

  const loadSettings = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await api.getSettings();
      setSettings(data);
      setPrefs(data.preferences || {});
    } catch (err) {
      setError(err.message || 'Failed to load settings.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSettings();
  }, [loadSettings]);

  const handleSave = async (e) => {
    e.preventDefault();
    setSavedMsg('');
    try {
      const updated = await api.updateSettings(prefs);
      setSettings(updated);
      setSavedMsg('Workspace security preferences saved.');
    } catch (err) {
      setError(err.message);
    }
  };

  if (loading) return <LoadingState message="Loading security settings..." />;
  if (error) return <ErrorState message={error} onRetry={loadSettings} />;

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-[#102D3A]">Settings &amp; Provider Configuration</h2>
        <p className="text-sm text-[#64808C]">
          Manage configurable LLM provider interfaces, deterministic security posture, and vector memory status.
        </p>
      </div>

      {savedMsg && (
        <div className="p-3.5 rounded-xl bg-[#16A085]/10 border border-[#16A085]/30 text-xs font-medium text-[#16A085]">
          {savedMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card>
          <div className="flex items-center gap-2 mb-4">
            <SettingsIcon className="w-4 h-4 text-[#00D9E8]" />
            <h3 className="text-sm font-semibold text-[#102D3A]">Security &amp; Provider Preferences</h3>
          </div>
          <form onSubmit={handleSave} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">
                Default Policy Posture
              </label>
              <select
                value={prefs.default_policy_mode || 'default_deny'}
                onChange={(e) => setPrefs({ ...prefs, default_policy_mode: e.target.value })}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
              >
                <option value="default_deny">default_deny (Enforced)</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">
                Prompt Injection Protection Mode
              </label>
              <select
                value={prefs.prompt_injection_mode || 'strict_isolation'}
                onChange={(e) => setPrefs({ ...prefs, prompt_injection_mode: e.target.value })}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
              >
                <option value="strict_isolation">strict_isolation (Deterministic + Taint)</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">
                LLM Provider Interface
              </label>
              <select
                value={prefs.llm_provider || 'mock'}
                onChange={(e) => setPrefs({ ...prefs, llm_provider: e.target.value })}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] text-xs bg-white"
              >
                <option value="mock">MockLLMProvider (Deterministic Local)</option>
              </select>
            </div>
            <Button type="submit">
              <Save className="w-4 h-4" />
              Save Preferences
            </Button>
          </form>
        </Card>

        <Card className="space-y-3 text-xs">
          <h3 className="text-sm font-semibold text-[#102D3A]">Runtime Environment Status</h3>
          <div className="flex items-center justify-between py-2 border-b border-[#D7F0F3]">
            <span className="text-[#64808C]">Environment</span>
            <Badge variant="cyan">{settings.app_env}</Badge>
          </div>
          <div className="flex items-center justify-between py-2 border-b border-[#D7F0F3]">
            <span className="text-[#64808C]">Active LLM Model</span>
            <span className="font-mono text-[#102D3A]">{settings.llm_model}</span>
          </div>
          <div className="flex items-center justify-between py-2 border-b border-[#D7F0F3]">
            <span className="text-[#64808C]">ChromaDB Vector Store</span>
            <Badge variant={settings.chroma_enabled ? 'success' : 'neutral'}>
              {settings.chroma_enabled ? 'Enabled' : 'Managed Local Fallback'}
            </Badge>
          </div>
          <div className="flex items-center justify-between py-2">
            <span className="text-[#64808C]">External LLM API Key</span>
            <Badge variant={settings.external_api_key_configured ? 'success' : 'neutral'}>
              {settings.external_api_key_configured ? 'Configured (Masked)' : 'Not Configured'}
            </Badge>
          </div>
        </Card>
      </div>
    </div>
  );
}
