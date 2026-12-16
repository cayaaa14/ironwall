import { useState, type FormEvent } from "react";
import {
  Server,
  Plus,
  Copy,
  Check,
  KeyRound,
  Upload,
  Eye,
  Send,
  SlidersHorizontal,
} from "lucide-react";
import { api } from "../api";
import { ConfirmModal } from "../components/ConfirmModal";
import type { ServerCredentials, ServerItem, ServerSettingsPayload } from "../types";

interface DashboardPageProps {
  servers: ServerItem[];
  onRefresh: () => Promise<void>;
  onNavigate: (tab: "preview", serverId: number) => void;
  notify: (kind: "success" | "error", text: string) => void;
}

function statusBadgeClass(desiredRevision: number, syncStatus: string): string {
  if (desiredRevision === 0) {
    return "bg-slate-700/40 text-slate-300 border-slate-600/50";
  }
  if (syncStatus === "rolled_back") {
    return "bg-amber-500/15 text-amber-300 border-amber-500/30";
  }
  return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
}

function formatLastPulled(ts: number | null): string {
  if (!ts) return "Never";
  return new Date(ts * 1000).toLocaleString();
}

const DEFAULT_SERVER_SETTINGS: ServerSettingsPayload = {
  ssh_port: 22,
  ssh_knock_port: 2222,
  snmp_port: 161,
  enable_port_knock: true,
  enable_trap_ban: true,
  enable_public_udp: false,
};

function settingsFromServer(srv: ServerItem): ServerSettingsPayload {
  return {
    ssh_port: srv.ssh_port,
    ssh_knock_port: srv.ssh_knock_port,
    snmp_port: srv.snmp_port,
    enable_port_knock: srv.enable_port_knock,
    enable_trap_ban: srv.enable_trap_ban,
    enable_public_udp: srv.enable_public_udp,
  };
}

interface ServerSettingsFieldsProps {
  idPrefix: string;
  value: ServerSettingsPayload;
  onChange: (next: ServerSettingsPayload) => void;
}

function ServerSettingsFields({ idPrefix, value, onChange }: ServerSettingsFieldsProps) {
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-3 gap-3">
        <div>
          <label
            htmlFor={`${idPrefix}-ssh-port`}
            className="mb-1 block text-xs font-medium text-slate-300"
          >
            SSH Port
          </label>
          <input
            id={`${idPrefix}-ssh-port`}
            type="number"
            min={1}
            max={65535}
            required
            value={value.ssh_port}
            onChange={(e) =>
              onChange({ ...value, ssh_port: Number(e.target.value) || 0 })
            }
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>
        <div>
          <label
            htmlFor={`${idPrefix}-knock-port`}
            className="mb-1 block text-xs font-medium text-slate-300"
          >
            SSH Knock Port
          </label>
          <input
            id={`${idPrefix}-knock-port`}
            type="number"
            min={1}
            max={65535}
            required
            value={value.ssh_knock_port}
            onChange={(e) =>
              onChange({ ...value, ssh_knock_port: Number(e.target.value) || 0 })
            }
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>
        <div>
          <label
            htmlFor={`${idPrefix}-snmp-port`}
            className="mb-1 block text-xs font-medium text-slate-300"
          >
            SNMP Port
          </label>
          <input
            id={`${idPrefix}-snmp-port`}
            type="number"
            min={1}
            max={65535}
            required
            value={value.snmp_port}
            onChange={(e) =>
              onChange({ ...value, snmp_port: Number(e.target.value) || 0 })
            }
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>
      </div>

      <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3">
        <div className="text-xs font-medium text-slate-300">Feature Flags</div>
        <label className="flex items-center justify-between gap-2 text-xs text-slate-200 cursor-pointer">
          <span>Port Knocking</span>
          <input
            type="checkbox"
            checked={value.enable_port_knock}
            onChange={(e) =>
              onChange({ ...value, enable_port_knock: e.target.checked })
            }
            className="h-4 w-4 rounded border-slate-600 bg-slate-900 text-indigo-500"
          />
        </label>
        <label className="flex items-center justify-between gap-2 text-xs text-slate-200 cursor-pointer">
          <span>Trap Auto-Ban</span>
          <input
            type="checkbox"
            checked={value.enable_trap_ban}
            onChange={(e) =>
              onChange({ ...value, enable_trap_ban: e.target.checked })
            }
            className="h-4 w-4 rounded border-slate-600 bg-slate-900 text-indigo-500"
          />
        </label>
        <label className="flex items-center justify-between gap-2 text-xs text-slate-200 cursor-pointer">
          <span>Public UDP</span>
          <input
            type="checkbox"
            checked={value.enable_public_udp}
            onChange={(e) =>
              onChange({ ...value, enable_public_udp: e.target.checked })
            }
            className="h-4 w-4 rounded border-slate-600 bg-slate-900 text-indigo-500"
          />
        </label>
      </div>
    </div>
  );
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
  const [registerSettings, setRegisterSettings] = useState<ServerSettingsPayload>(
    DEFAULT_SERVER_SETTINGS
  );
  const [submitting, setSubmitting] = useState(false);
  const [editingServer, setEditingServer] = useState<ServerItem | null>(null);
  const [editSettings, setEditSettings] = useState<ServerSettingsPayload>(
    DEFAULT_SERVER_SETTINGS
  );
  const [savingSettings, setSavingSettings] = useState(false);
  const [credentials, setCredentials] = useState<ServerCredentials | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const [confirmAction, setConfirmAction] = useState<{
    title: string;
    description: string;
    confirmLabel: string;
    danger?: boolean;
    run: () => Promise<void>;
  } | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const publishedCount = servers.filter((s) => s.desired_revision > 0).length;
  const draftCount = servers.filter((s) => s.desired_revision === 0).length;
  const pulledCount = servers.filter((s) => s.last_seen_at !== null).length;

  async function handleRegister(e: FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    try {
      const creds = await api.registerServer({
        name,
        hostname,
        ...registerSettings,
      });
      setCredentials(creds);
      setShowRegister(false);
      setName("");
      setHostname("");
      setRegisterSettings(DEFAULT_SERVER_SETTINGS);
      notify("success", `Registered server "${creds.server_name}". Copy the one-time pull token now.`);
      await onRefresh();
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Failed to register server");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSaveSettings(e: FormEvent) {
    e.preventDefault();
    if (!editingServer) return;
    setSavingSettings(true);
    try {
      await api.updateServerSettings(editingServer.id, editSettings);
      notify(
        "success",
        `Updated settings for "${editingServer.name}". Publish a new revision for changes to take effect.`
      );
      setEditingServer(null);
      await onRefresh();
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Failed to update server settings");
    } finally {
      setSavingSettings(false);
    }
  }

  async function copyText(text: string, kind: "token" | "cmd") {
    try {
      await navigator.clipboard.writeText(text);
      if (kind === "token") {
        setCopiedToken(true);
        setTimeout(() => setCopiedToken(false), 2000);
        notify("success", "Copied server pull token to clipboard.");
      } else {
        setCopiedCmd(true);
        setTimeout(() => setCopiedCmd(false), 2000);
        notify("success", "Copied curl + nft validation command to clipboard.");
      }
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
            Register Linux servers, publish versioned nftables.conf revisions, and pull via curl or direct download.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          {servers.length > 0 && (
            <button
              type="button"
              onClick={() =>
                setConfirmAction({
                  title: "Publish Revisions for Entire Fleet?",
                  description: `This will render and freeze a new nftables.conf revision with SHA-256 checksum for all ${servers.length} server(s).`,
                  confirmLabel: "Publish All",
                  run: async () => {
                    const res = await api.publishAll();
                    notify("success", `Published new revision for ${res.server_count} server(s).`);
                    await onRefresh();
                  },
                })
              }
              className="inline-flex items-center gap-2 rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3.5 py-2 text-sm font-medium text-indigo-200 hover:bg-indigo-600/30"
            >
              <Upload className="h-4 w-4" />
              Publish All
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
          <div className="text-xs font-medium text-emerald-400">Published</div>
          <div className="mt-1 text-2xl font-bold text-emerald-300">{publishedCount}</div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs font-medium text-slate-400">Draft (Unpublished)</div>
          <div className="mt-1 text-2xl font-bold text-slate-200">{draftCount}</div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs font-medium text-sky-400">Pulled via API</div>
          <div className="mt-1 text-2xl font-bold text-sky-300">{pulledCount}</div>
        </div>
      </div>

      {/* Empty onboarding state */}
      {servers.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-700 bg-slate-900/50 p-10 text-center">
          <Server className="mx-auto h-10 w-10 text-slate-500" />
          <h3 className="mt-3 text-lg font-semibold text-white">No servers registered yet</h3>
          <p className="mx-auto mt-1.5 max-w-lg text-sm text-slate-400">
            Register your first Linux server to generate a one-time Bearer pull token and ready-to-run{" "}
            <code className="text-indigo-300">curl + nft -c -f</code> snippet — no daemon required on managed nodes.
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
                <th className="px-4 py-3">Ports & Flags</th>
                <th className="px-4 py-3">Latest Revision</th>
                <th className="px-4 py-3">Last Pulled</th>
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
                        srv.desired_revision,
                        srv.sync_status
                      )}`}
                    >
                      {srv.status_label}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-mono text-xs text-slate-300">
                      SSH {srv.ssh_port} · Knock {srv.ssh_knock_port} · SNMP {srv.snmp_port}
                    </div>
                    <div className="mt-1 flex flex-wrap gap-1">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                          srv.enable_port_knock
                            ? "bg-indigo-500/15 text-indigo-300"
                            : "bg-slate-800 text-slate-500"
                        }`}
                      >
                        {srv.enable_port_knock ? "Knock: ON" : "Knock: OFF"}
                      </span>
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                          srv.enable_trap_ban
                            ? "bg-emerald-500/15 text-emerald-300"
                            : "bg-slate-800 text-slate-500"
                        }`}
                      >
                        {srv.enable_trap_ban ? "Trap-Ban: ON" : "Trap-Ban: OFF"}
                      </span>
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                          srv.enable_public_udp
                            ? "bg-amber-500/15 text-amber-300"
                            : "bg-slate-800 text-slate-500"
                        }`}
                      >
                        {srv.enable_public_udp ? "Public UDP: ON" : "Public UDP: OFF"}
                      </span>
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-300">
                    {srv.desired_revision > 0 ? `rev ${srv.desired_revision}` : "—"}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-400">
                    {formatLastPulled(srv.last_seen_at)}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center justify-end gap-1.5">
                      <button
                        type="button"
                        onClick={() => {
                          setEditingServer(srv);
                          setEditSettings(settingsFromServer(srv));
                        }}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
                      >
                        <SlidersHorizontal className="h-3.5 w-3.5" />
                        Edit Settings
                      </button>
                      <button
                        type="button"
                        onClick={() => onNavigate("preview", srv.id)}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
                      >
                        <Eye className="h-3.5 w-3.5" />
                        Preview & Download
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          setConfirmAction({
                            title: `Publish Revision for ${srv.name}?`,
                            description: `Render and freeze a new nftables.conf revision for "${srv.name}" (${srv.hostname}) ready for curl pull or download.`,
                            confirmLabel: "Publish Revision",
                            run: async () => {
                              const res = await api.publishServer(srv.id);
                              notify(
                                "success",
                                `Published rev ${res.revision} for ${srv.name}.`
                              );
                              await onRefresh();
                            },
                          })
                        }
                        className="inline-flex items-center gap-1 rounded-md border border-indigo-500/40 bg-indigo-600/20 px-2.5 py-1.5 text-xs text-indigo-200 hover:bg-indigo-600/30"
                      >
                        <Send className="h-3.5 w-3.5" />
                        Publish
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          setConfirmAction({
                            title: `Rotate Pull Token for ${srv.name}?`,
                            description:
                              "The current Bearer token for /api/v1/pull/nftables.conf will be immediately revoked.",
                            confirmLabel: "Rotate Token",
                            danger: true,
                            run: async () => {
                              const creds = await api.rotateToken(srv.id);
                              setCredentials(creds);
                              notify("success", `Rotated pull token for ${srv.name}.`);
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
              Creates a server record and generates a one-time Bearer pull token.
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
              <ServerSettingsFields
                idPrefix="reg"
                value={registerSettings}
                onChange={setRegisterSettings}
              />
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

      {/* Edit Server Settings Modal */}
      {editingServer && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <h3 className="text-lg font-semibold text-white">
              Edit Settings — {editingServer.name}
            </h3>
            <p className="mt-1 text-xs text-slate-400">
              Update custom ports and nftables feature flags for {editingServer.hostname}.
            </p>
            <div className="mt-3 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200 space-y-1">
              <p>
                <strong>Warning:</strong> Ensure <code className="text-amber-100">Port</code> in{" "}
                <code className="text-amber-100">/etc/ssh/sshd_config</code> matches your configured SSH port before running{" "}
                <code className="text-amber-100">nft -f</code> to avoid locking yourself out.
              </p>
              <p className="text-amber-300/90">
                Changes are saved as draft settings — click <strong>Publish</strong> afterward to apply them to the latest revision.
              </p>
            </div>
            <form onSubmit={handleSaveSettings} className="mt-4 space-y-4">
              <ServerSettingsFields
                idPrefix="edit"
                value={editSettings}
                onChange={setEditSettings}
              />
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setEditingServer(null)}
                  className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm text-slate-200 hover:bg-slate-700"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingSettings}
                  className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
                >
                  {savingSettings ? "Saving..." : "Save Settings"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* One-Time Pull Credentials Modal */}
      {credentials && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-2xl rounded-xl border border-emerald-500/40 bg-slate-900 p-6 shadow-2xl space-y-4">
            <div>
              <h3 className="text-lg font-semibold text-white">
                Server Pull Credentials — {credentials.server_name}
              </h3>
              <p className="mt-1 text-xs text-amber-300">
                Save this Bearer token now. It is stored only as a SHA-256 hash and will not be shown again.
              </p>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-xs font-medium text-slate-300">Server Pull Token</span>
                <button
                  type="button"
                  onClick={() => copyText(credentials.server_token, "token")}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700"
                >
                  {copiedToken ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedToken ? "Copied" : "Copy Token"}
                </button>
              </div>
              <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs text-indigo-300">
                {credentials.server_token}
              </pre>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-xs font-medium text-slate-300">
                  Manual Pull, Validate (nft -c -f) & Apply Command
                </span>
                <button
                  type="button"
                  onClick={() => copyText(credentials.pull_command, "cmd")}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3 py-1 text-xs font-medium text-white hover:bg-emerald-500"
                >
                  {copiedCmd ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedCmd ? "Copied" : "Copy Command"}
                </button>
              </div>
              <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs text-emerald-300">
                {credentials.pull_command}
              </pre>
            </div>

            <div className="flex justify-end pt-2">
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
