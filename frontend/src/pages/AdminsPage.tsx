import { useCallback, useEffect, useState, type FormEvent } from "react";
import { KeyRound, Plus, ShieldCheck, Trash2, UserCheck, UserX } from "lucide-react";
import { api } from "../api";
import { ConfirmModal } from "../components/ConfirmModal";
import type { AdminUserItem } from "../types";

interface AdminsPageProps {
  currentUserEmail: string | null;
  notify: (kind: "success" | "error", text: string) => void;
}

export function AdminsPage({ currentUserEmail, notify }: AdminsPageProps) {
  const [users, setUsers] = useState<AdminUserItem[]>([]);
  const [loading, setLoading] = useState(true);

  const [showAdd, setShowAdd] = useState(false);
  const [newEmail, setNewEmail] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [adding, setAdding] = useState(false);

  const [passwordTarget, setPasswordTarget] = useState<AdminUserItem | null>(null);
  const [resetPassword, setResetPassword] = useState("");
  const [savingPassword, setSavingPassword] = useState(false);

  const [confirmAction, setConfirmAction] = useState<{
    title: string;
    description: string;
    confirmLabel: string;
    danger?: boolean;
    run: () => Promise<void>;
  } | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const loadUsers = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.listAdminUsers();
      setUsers(res.users);
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Failed to load admin users");
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  async function handleAddAdmin(e: FormEvent) {
    e.preventDefault();
    setAdding(true);
    try {
      const payload: { email: string; password?: string } = { email: newEmail.trim() };
      if (newPassword.trim()) {
        payload.password = newPassword;
      }
      const res = await api.createAdminUser(payload);
      setShowAdd(false);
      setNewEmail("");
      setNewPassword("");
      notify("success", `Added admin "${res.user.email}".`);
      await loadUsers();
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Failed to add admin");
    } finally {
      setAdding(false);
    }
  }

  async function handleSavePassword(e: FormEvent) {
    e.preventDefault();
    if (!passwordTarget) return;
    setSavingPassword(true);
    try {
      await api.updateAdminUser(passwordTarget.id, { password: resetPassword });
      notify("success", `Updated password for "${passwordTarget.email}".`);
      setPasswordTarget(null);
      setResetPassword("");
      await loadUsers();
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Failed to update password");
    } finally {
      setSavingPassword(false);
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

  const normalizedMe = currentUserEmail?.trim().toLowerCase() ?? "";

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Admin Users</h2>
          <p className="text-sm text-slate-400">
            Manage database-backed Control Plane administrators (SSO-only or password-enabled) with instant revocation.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowAdd(true)}
          className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-3.5 py-2 text-sm font-semibold text-white hover:bg-indigo-500"
        >
          <Plus className="h-4 w-4" />
          Add Admin
        </button>
      </div>

      {loading ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-8 text-center text-sm text-slate-400">
          Loading admin users...
        </div>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
          <table className="min-w-full divide-y divide-slate-800 text-sm">
            <thead className="bg-slate-900 text-left text-xs uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3">Email</th>
                <th className="px-4 py-3">Login Type</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Created</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {users.map((u) => {
                const isSelf = normalizedMe !== "" && u.email.toLowerCase() === normalizedMe;
                return (
                  <tr key={u.id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2 font-medium text-white">
                        <ShieldCheck className="h-4 w-4 text-indigo-400" />
                        <span>{u.email}</span>
                        {isSelf && (
                          <span className="rounded bg-indigo-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-indigo-300">
                            You
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-xs">
                      {u.has_password ? (
                        <span className="inline-flex items-center rounded-md border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 font-medium text-sky-200">
                          SSO + Password
                        </span>
                      ) : (
                        <span className="inline-flex items-center rounded-md border border-slate-700 bg-slate-800 px-2 py-0.5 font-medium text-slate-300">
                          SSO Only
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                          u.is_active
                            ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-300"
                            : "border-rose-500/30 bg-rose-500/15 text-rose-300"
                        }`}
                      >
                        {u.is_active ? "Active" : "Disabled"}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-400">
                      {new Date(u.created_at * 1000).toLocaleString()}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={() => {
                            setPasswordTarget(u);
                            setResetPassword("");
                          }}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
                        >
                          <KeyRound className="h-3.5 w-3.5" />
                          {u.has_password ? "Reset Password" : "Set Password"}
                        </button>
                        <button
                          type="button"
                          disabled={isSelf}
                          onClick={() =>
                            setConfirmAction({
                              title: u.is_active
                                ? `Disable Admin "${u.email}"?`
                                : `Enable Admin "${u.email}"?`,
                              description: u.is_active
                                ? "Active sessions for this admin will be immediately revoked."
                                : "This admin will be able to sign in again.",
                              confirmLabel: u.is_active ? "Disable" : "Enable",
                              danger: u.is_active,
                              run: async () => {
                                await api.updateAdminUser(u.id, { is_active: !u.is_active });
                                notify(
                                  "success",
                                  `${u.is_active ? "Disabled" : "Enabled"} admin "${u.email}".`
                                );
                                await loadUsers();
                              },
                            })
                          }
                          className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-xs text-amber-200 hover:bg-amber-500/20 disabled:cursor-not-allowed disabled:opacity-40"
                        >
                          {u.is_active ? (
                            <>
                              <UserX className="h-3.5 w-3.5" />
                              Disable
                            </>
                          ) : (
                            <>
                              <UserCheck className="h-3.5 w-3.5" />
                              Enable
                            </>
                          )}
                        </button>
                        <button
                          type="button"
                          disabled={isSelf}
                          onClick={() =>
                            setConfirmAction({
                              title: `Delete Admin "${u.email}"?`,
                              description:
                                "This permanently removes the admin account and revokes any active session.",
                              confirmLabel: "Delete Admin",
                              danger: true,
                              run: async () => {
                                await api.deleteAdminUser(u.id);
                                notify("success", `Deleted admin "${u.email}".`);
                                await loadUsers();
                              },
                            })
                          }
                          className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/10 px-2.5 py-1.5 text-xs text-rose-200 hover:bg-rose-500/20 disabled:cursor-not-allowed disabled:opacity-40"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Add Admin Modal */}
      {showAdd && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <h3 className="text-lg font-semibold text-white">Add Admin User</h3>
            <p className="mt-1 text-xs text-slate-400">
              Leave password blank to create an SSO-only account (Google OIDC).
            </p>
            <form onSubmit={handleAddAdmin} className="mt-4 space-y-4">
              <div>
                <label htmlFor="new-admin-email" className="mb-1 block text-xs font-medium text-slate-300">
                  Admin Email
                </label>
                <input
                  id="new-admin-email"
                  type="email"
                  required
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                  placeholder="operator@example.com"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="new-admin-pw" className="mb-1 block text-xs font-medium text-slate-300">
                  Password (optional)
                </label>
                <input
                  id="new-admin-pw"
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="Leave blank for SSO Only"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowAdd(false)}
                  className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm text-slate-200 hover:bg-slate-700"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={adding}
                  className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
                >
                  {adding ? "Creating..." : "Create Admin"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Set/Reset Password Modal */}
      {passwordTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <h3 className="text-lg font-semibold text-white">
              {passwordTarget.has_password ? "Reset Password" : "Set Password"} — {passwordTarget.email}
            </h3>
            <form onSubmit={handleSavePassword} className="mt-4 space-y-4">
              <div>
                <label htmlFor="reset-admin-pw" className="mb-1 block text-xs font-medium text-slate-300">
                  New Password
                </label>
                <input
                  id="reset-admin-pw"
                  type="password"
                  required
                  value={resetPassword}
                  onChange={(e) => setResetPassword(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setPasswordTarget(null)}
                  className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm text-slate-200 hover:bg-slate-700"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingPassword}
                  className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
                >
                  {savingPassword ? "Saving..." : "Save Password"}
                </button>
              </div>
            </form>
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
