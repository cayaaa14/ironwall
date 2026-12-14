import { useState, type FormEvent } from "react";
import {
  Server,
  Plus,
  Copy,
  Check,
  KeyRound,
  Rocket,
  Eye,
  Activity,
  Send,
} from "lucide-react";
import { api } from "../api";
import { ConfirmModal } from "../components/ConfirmModal";
import type { ServerCredentials, ServerItem } from "../types";

interface DashboardPageProps {
  servers: ServerItem[];
  onRefresh: () => Promise<void>;
  onNavigate: (tab: "preview" | "runtime", serverId: number) => void;
  notify: (kind: "success" | "error", text: string) => void;
}

function statusBadgeClass(syncStatus: string): string {
  switch (syncStatus) {
    case "applied":
      return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
    case "drift":
    case "rolled_back":
      return "bg-amber-500/15 text-amber-300 border-amber-500/30";
    case "failed":
    case "unreachable":
      return "bg-rose-500/15 text-rose-300 border-rose-500/30";
    default:
      return "bg-sky-500/15 text-sky-300 border-sky-500/30";
  }
}

export function DashboardPage({
  servers,
  onRefresh,
  onNavigate,
  notify,
}: DashboardPageProps) {
  const [showRegister, setShowRegister] = useState(false);
  const [name, setName] = useState("");
  const [hostname, setHostname] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [credentials, setCredentials] = useState<ServerCredentials | null>(null);
  const [copied, setCopied] = useState(false);

  const [confirmAction, setConfirmAction] = useState<{
    title: string;
    description: string;
    confirmLabel: string;
    danger?: boolean;
    run: () => Promise<void>;
  } | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const syncedCount = servers.filter((s) => s.sync_status === "applied").length;
  const driftCount = servers.filter(
    (s) => s.sync_status === "drift" || s.sync_status === "rolled_back"
  ).length;
  const offlineCount = servers.filter(
    (s) => s.sync_status === "failed" || s.sync_status === "unreachable"
  ).length;

  async function handleRegister(e: FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    try {
      const creds = await api.registerServer({ name, hostname });
      setCredentials(creds);
      setShowRegister(false);
      setName("");
      setHostname("");
      notify("success", `Registered server "${creds.server_name}". Copy the one-time token now.`);
      await onRefresh();
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Failed to register server");
    } finally {
      setSubmitting(false);
    }
  }

  async function copyConfig(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
      notify("success", "Copied agent config.toml to clipboard.");
    } catch {
      notify("error", "Clipboard access unavailable; copy manually from the box.");
    }
  }

  async function runConfirmed() {
    if (!confirmAction) return;
    setConfirmBusy(true);
    try {
      await confirmAction.run();
      setConfirmAction(null);
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Action failed");
    } finally {
      setConfirmBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Fleet Inventory</h2>
          <p className="text-sm text-slate-400">
            Monitor nftables revision status, register nodes, and stage signed rollouts.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          {servers.length > 0 && (
            <button
              type="button"
              onClick={() =>
                setConfirmAction({
                  title: "Deploy to Entire Fleet?",
                  description: `This will compile, sign, and stage a new revision for all ${servers.length} server(s). Agents will pull and verify automatically.`,
                  confirmLabel: "Deploy All",
                  run: async () => {
                    const res = await api.rolloutDeployAll();
                    notify("success", `Staged rollout for ${res.server_count} server(s).`);
                    await onRefresh();
                  },
                })
              }
              className="inline-flex items-center gap-2 rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3.5 py-2 text-sm font-medium text-indigo-200 hover:bg-indigo-600/30"
            >
              <Rocket className="h-4 w-4" />
              Deploy All
            </button>
          )}
          <button
            type="button"
            onClick={() => setShowRegister(true)}
            className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-3.5 py-2 text-sm font-semibold text-white hover:bg-indigo-500"
          >
            <Plus className="h-4 w-4" />
            Register Server
          </button>
        </div>
      </div>

      {/* Summary cards */}
      <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs font-medium text-slate-400">Total Nodes</div>
          <div className="mt-1 text-2xl font-bold text-white">{servers.length}</div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs font-medium text-emerald-400">In Sync</div>
          <div className="mt-1 text-2xl font-bold text-emerald-300">{syncedCount}</div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs font-medium text-amber-400">Drift / Rolled Back</div>
          <div className="mt-1 text-2xl font-bold text-amber-300">{driftCount}</div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs font-medium text-rose-400">Failed / Unreachable</div>
          <div className="mt-1 text-2xl font-bold text-rose-300">{offlineCount}</div>
        </div>
      </div>

      {/* Empty onboarding state */}
      {servers.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-700 bg-slate-900/50 p-10 text-center">
          <Server className="mx-auto h-10 w-10 text-slate-500" />
          <h3 className="mt-3 text-lg font-semibold text-white">No servers registered yet</h3>
          <p className="mx-auto mt-1.5 max-w-lg text-sm text-slate-400">
            Start by registering your first Linux node to generate a one-time agent bearer token
            and Ed25519 verifying key, then paste the generated{" "}
            <code className="text-indigo-300">config.toml</code> onto the node.
          </p>
          <button
            type="button"
            onClick={() => setShowRegister(true)}
            className="mt-5 inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500"
          >
            <Plus className="h-4 w-4" />
            Register First Server
          </button>
        </div>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
          <table className="min-w-full divide-y divide-slate-800 text-sm">
            <thead className="bg-slate-900 text-left text-xs uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3">Node</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Revisions (Active / Desired)</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {servers.map((srv) => (
                <tr key={srv.id} className="hover:bg-slate-800/40">
                  <td className="px-4 py-3">
                    <div className="font-semibold text-white">{srv.name}</div>
                    <div className="text-xs text-slate-400">{srv.hostname}</div>
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${statusBadgeClass(
                        srv.sync_status
                      )}`}
                    >
                      {srv.status_label}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-300">
                    rev {srv.active_revision} / rev {srv.desired_revision}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center justify-end gap-1.5">
                      <button
                        type="button"
                        onClick={() => onNavigate("preview", srv.id)}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
                      >
                        <Eye className="h-3.5 w-3.5" />
                        Preview
                      </button>
                      <button
                        type="button"
                        onClick={() => onNavigate("runtime", srv.id)}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
                      >
                        <Activity className="h-3.5 w-3.5" />
                        Runtime
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          setConfirmAction({
                            title: `Canary Rollout to ${srv.name}?`,
                            description: `Stage a new signed nftables revision exclusively for "${srv.name}" (${srv.hostname}).`,
                            confirmLabel: "Stage Canary",
                            run: async () => {
                              await api.rolloutCanary(srv.id);
                              notify("success", `Staged canary rollout for ${srv.name}.`);
                              await onRefresh();
                            },
                          })
                        }
                        className="inline-flex items-center gap-1 rounded-md border border-indigo-500/40 bg-indigo-600/20 px-2.5 py-1.5 text-xs text-indigo-200 hover:bg-indigo-600/30"
                      >
                        <Send className="h-3.5 w-3.5" />
                        Canary
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          setConfirmAction({
                            title: `Rotate Agent Token for ${srv.name}?`,
                            description:
                              "The current bearer token will be immediately revoked. You must update /etc/ironwall-agent/config.toml on this node.",
                            confirmLabel: "Rotate Token",
                            danger: true,
                            run: async () => {
                              const creds = await api.rotateToken(srv.id);
                              setCredentials(creds);
                              notify("success", `Rotated agent token for ${srv.name}.`);
                            },
                          })
                        }
                        className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-xs text-amber-200 hover:bg-amber-500/20"
                      >
                        <KeyRound className="h-3.5 w-3.5" />
                        Rotate
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Register Server Modal */}
      {showRegister && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <h3 className="text-lg font-semibold text-white">Register New Node</h3>
            <p className="mt-1 text-xs text-slate-400">
              Creates a server record and generates a one-time agent token.
            </p>
            <form onSubmit={handleRegister} className="mt-4 space-y-4">
              <div>
                <label htmlFor="srv-name" className="block text-xs font-medium text-slate-300 mb-1">
                  Server Name
                </label>
                <input
                  id="srv-name"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="web-prod-01"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="srv-host" className="block text-xs font-medium text-slate-300 mb-1">
                  Hostname / FQDN
                </label>
                <input
                  id="srv-host"
                  required
                  value={hostname}
                  onChange={(e) => setHostname(e.target.value)}
                  placeholder="web-prod-01.internal"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowRegister(false)}
                  className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm text-slate-200 hover:bg-slate-700"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
                >
                  {submitting ? "Registering..." : "Create Node"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* One-Time Credentials Modal */}
      {credentials && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-xl rounded-xl border border-emerald-500/40 bg-slate-900 p-6 shadow-2xl">
            <h3 className="text-lg font-semibold text-white">
              Agent Credentials — {credentials.server_name}
            </h3>
            <p className="mt-1 text-xs text-amber-300">
              Save this token now. It is stored only as an Argon2/SHA-256 hash and will not be shown again.
            </p>
            <div className="mt-4">
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-xs font-medium text-slate-300">
                  /etc/ironwall-agent/config.toml
                </span>
                <button
                  type="button"
                  onClick={() => copyConfig(credentials.config_toml)}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3 py-1 text-xs font-medium text-white hover:bg-emerald-500"
                >
                  {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copied ? "Copied" : "Copy config.toml"}
                </button>
              </div>
              <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs text-emerald-300">
                {credentials.config_toml}
              </pre>
            </div>
            <div className="mt-5 flex justify-end">
              <button
                type="button"
                onClick={() => setCredentials(null)}
                className="rounded-lg bg-slate-800 px-4 py-2 text-sm font-medium text-white hover:bg-slate-700"
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}

      <ConfirmModal
        open={confirmAction !== null}
        title={confirmAction?.title ?? ""}
        description={confirmAction?.description ?? ""}
        confirmLabel={confirmAction?.confirmLabel ?? "Confirm"}
        danger={confirmAction?.danger}
        busy={confirmBusy}
        onConfirm={runConfirmed}
        onCancel={() => setConfirmAction(null)}
      />
    </div>
  );
}
