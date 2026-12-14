import { useState, type FormEvent } from "react";
import { Shield, Lock } from "lucide-react";
import { api, setCsrfToken } from "../api";

interface LoginPageProps {
  googleSsoEnabled: boolean;
  passwordAuthEnabled: boolean;
  onLoggedIn: () => Promise<void>;
}

export function LoginPage({
  googleSsoEnabled,
  passwordAuthEnabled,
  onLoggedIn,
}: LoginPageProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await api.login(email, password);
      setCsrfToken(res.csrf_token);
      await onLoggedIn();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-slate-950 px-4">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900/90 p-8 shadow-2xl">
        <div className="flex items-center gap-3 mb-6">
          <div className="rounded-xl bg-indigo-500/15 p-2.5 text-indigo-400">
            <Shield className="h-7 w-7" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">Ironwall Control Plane</h1>
            <p className="text-xs text-slate-400">Centralized nftables Fleet Management</p>
          </div>
        </div>

        {error && (
          <div
            role="alert"
            className="mb-4 rounded-lg border border-rose-500/40 bg-rose-950/70 px-3.5 py-2.5 text-sm text-rose-200"
          >
            {error}
          </div>
        )}

        {googleSsoEnabled && (
          <a
            href="/auth/google/start"
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-white px-4 py-2.5 text-sm font-semibold text-slate-900 hover:bg-slate-100 transition"
          >
            Sign in with Google
          </a>
        )}

        {googleSsoEnabled && passwordAuthEnabled && (
          <div className="my-5 flex items-center gap-3 text-xs text-slate-500">
            <div className="h-px flex-1 bg-slate-800" />
            <span>or emergency local admin</span>
            <div className="h-px flex-1 bg-slate-800" />
          </div>
        )}

        {passwordAuthEnabled && (
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="login-email" className="block text-xs font-medium text-slate-300 mb-1">
                Admin Email
              </label>
              <input
                id="login-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@example.com"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="login-password" className="block text-xs font-medium text-slate-300 mb-1">
                Password
              </label>
              <input
                id="login-password"
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={submitting}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              <Lock className="h-4 w-4" />
              {submitting ? "Signing in..." : "Sign in with Password"}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
