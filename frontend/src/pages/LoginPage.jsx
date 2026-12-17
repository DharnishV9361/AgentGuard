import { useState } from 'react';
import { Lock, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { Button, Card } from '../components/ui/Primitives';

export function LoginPage() {
  const { login, register } = useAuth();
  const [mode, setMode] = useState('login');
  const [username, setUsername] = useState('alex');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('AgentGuard!2026');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      if (mode === 'login') {
        await login(username, password);
      } else {
        await register(username, email, password);
      }
    } catch (err) {
      setError(err.message || 'Authentication failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#F4FBFD] flex items-center justify-center p-4">
      <div className="w-full max-w-md">
        <div className="text-center mb-6">
          <div className="w-12 h-12 rounded-2xl bg-[#00D9E8] text-[#102D3A] flex items-center justify-center mx-auto shadow-soft">
            <ShieldCheck className="w-7 h-7" />
          </div>
          <h1 className="mt-3 text-2xl font-bold text-[#102D3A]">AgentGuard</h1>
          <p className="text-sm text-[#64808C]">Your AI. Your Data. Your Rules.</p>
        </div>

        <Card>
          <div className="flex border-b border-[#D7F0F3] mb-5">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError('');
              }}
              className={`flex-1 pb-2.5 text-sm font-semibold border-b-2 transition-colors ${
                mode === 'login'
                  ? 'border-[#00D9E8] text-[#102D3A]'
                  : 'border-transparent text-[#64808C]'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setUsername('');
                setPassword('');
                setError('');
              }}
              className={`flex-1 pb-2.5 text-sm font-semibold border-b-2 transition-colors ${
                mode === 'register'
                  ? 'border-[#00D9E8] text-[#102D3A]'
                  : 'border-transparent text-[#64808C]'
              }`}
            >
              Create Account
            </button>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">Username</label>
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] bg-white text-sm text-[#102D3A] focus:outline-none focus:border-[#00D9E8]"
                placeholder="alex"
              />
            </div>

            {mode === 'register' && (
              <div>
                <label className="block text-xs font-medium text-[#102D3A] mb-1">Email</label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] bg-white text-sm text-[#102D3A] focus:outline-none focus:border-[#00D9E8]"
                  placeholder="you@example.com"
                />
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-[#102D3A] mb-1">Password</label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-[#D7F0F3] bg-white text-sm text-[#102D3A] focus:outline-none focus:border-[#00D9E8]"
              />
            </div>

            {error && (
              <div className="p-3 rounded-lg bg-[#E85D75]/10 border border-[#E85D75]/30 text-xs text-[#C0304B]">
                {error}
              </div>
            )}

            <Button type="submit" disabled={submitting} className="w-full">
              <Lock className="w-4 h-4" />
              {submitting
                ? 'Authenticating...'
                : mode === 'login'
                ? 'Sign In to Security Console'
                : 'Register & Sign In'}
            </Button>
          </form>

          {mode === 'login' && (
            <div className="mt-4 p-3 rounded-lg bg-[#F4FBFD] border border-[#D7F0F3] text-xs text-[#64808C]">
              Demo workspace account: <span className="font-semibold text-[#102D3A]">alex</span> /{' '}
              <span className="font-semibold text-[#102D3A]">AgentGuard!2026</span>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
