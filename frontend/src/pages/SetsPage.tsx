import { useMemo, useState, type FormEvent } from "react";
import { Plus, Trash2, Search } from "lucide-react";
import { api } from "../api";
import { ConfirmModal } from "../components/ConfirmModal";
import type { GroupItem, ServerItem, SetCatalogItem, SetEntryItem } from "../types";

interface SetsPageProps {
  catalog: SetCatalogItem[];
  entries: SetEntryItem[];
  servers: ServerItem[];
  groups: GroupItem[];
  onRefresh: () => Promise<void>;
  notify: (kind: "success" | "error", text: string) => void;
}

export function SetsPage({
  catalog,
  entries,
  servers,
  groups,
  onRefresh,
  notify,
}: SetsPageProps) {
  const [scope, setScope] = useState<"global" | "group" | "server">("global");
  const [scopeId, setScopeId] = useState<string>("");
  const [setName, setSetName] = useState<string>(catalog[0]?.key ?? "staff");
  const [value, setValue] = useState("");
  const [action, setAction] = useState<"include" | "exclude">("include");
  const [label, setLabel] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [search, setSearch] = useState("");
  const [deleteTarget, setDeleteTarget] = useState<SetEntryItem | null>(null);
  const [deleting, setDeleting] = useState(false);

  const selectedCatalog = useMemo(
    () => catalog.find((c) => c.key === setName) ?? catalog[0],
    [catalog, setName]
  );

  const filteredEntries = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter(
      (e) =>
        e.set_name.toLowerCase().includes(q) ||
        e.value.toLowerCase().includes(q) ||
        (e.label ?? "").toLowerCase().includes(q) ||
        e.scope.toLowerCase().includes(q)
    );
  }, [entries, search]);

  function resolveScopeLabel(entry: SetEntryItem): string {
    if (entry.scope === "global") return "Global";
    if (entry.scope === "group") {
      const grp = groups.find((g) => g.id === entry.scope_id);
      return grp ? `Group: ${grp.name}` : `Group #${entry.scope_id ?? "?"}`;
    }
    const srv = servers.find((s) => s.id === entry.scope_id);
    return srv ? `Server: ${srv.name}` : `Server #${entry.scope_id ?? "?"}`;
  }

  async function handleAdd(e: FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    try {
      const parsedScopeId =
        scope === "global" ? null : scopeId ? Number(scopeId) : null;
      await api.createSetEntry({
        scope,
        scope_id: parsedScopeId,
        set_name: setName,
        value,
        action,
        label: label.trim() || null,
      });
      setValue("");
      setLabel("");
      notify("success", `Added "${value}" to ${setName}.`);
      await onRefresh();
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Failed to add set entry");
    } finally {
      setSubmitting(false);
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.deleteSetEntry(deleteTarget.id);
      notify("success", `Deleted entry "${deleteTarget.value}".`);
      setDeleteTarget(null);
      await onRefresh();
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Failed to delete entry");
    } finally {
      setDeleting(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Sets & Ruleset Manager</h2>
        <p className="text-sm text-slate-400">
          Manage 3-layer inherited nftables sets (Global → Group → Server). IPv4 and IPv6 are routed automatically.
        </p>
      </div>

      {/* Add entry form */}
      <form
        onSubmit={handleAdd}
        className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4"
      >
        <h3 className="text-sm font-semibold text-white">Add Set Entry</h3>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <div>
            <label htmlFor="set-select" className="block text-xs font-medium text-slate-300 mb-1">
              Set Name
            </label>
            <select
              id="set-select"
              value={setName}
              onChange={(e) => setSetName(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
            >
              {catalog.map((item) => (
                <option key={item.key} value={item.key}>
                  {item.label} ({item.key})
                </option>
              ))}
            </select>
            {selectedCatalog && (
              <p className="mt-1.5 text-xs text-slate-400">
                {selectedCatalog.description}{" "}
                <span className="text-indigo-300">Example: {selectedCatalog.example}</span>
              </p>
            )}
          </div>

          <div>
            <label htmlFor="scope-select" className="block text-xs font-medium text-slate-300 mb-1">
              Scope
            </label>
            <select
              id="scope-select"
              value={scope}
              onChange={(e) => {
                const next = e.target.value as "global" | "group" | "server";
                setScope(next);
                if (next === "group") {
                  setScopeId(groups[0] ? String(groups[0].id) : "");
                } else if (next === "server") {
                  setScopeId(servers[0] ? String(servers[0].id) : "");
                } else {
                  setScopeId("");
                }
              }}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
            >
              <option value="global">Global (All Servers)</option>
              <option value="group">Group</option>
              <option value="server">Specific Server</option>
            </select>

            {scope === "group" && (
              <div className="mt-2">
                <label htmlFor="group-picker" className="sr-only">
                  Select Group
                </label>
                <select
                  id="group-picker"
                  required
                  value={scopeId}
                  onChange={(e) => setScopeId(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
                >
                  {groups.length === 0 ? (
                    <option value="">No groups available</option>
                  ) : (
                    groups.map((g) => (
                      <option key={g.id} value={g.id}>
                        {g.name}
                      </option>
                    ))
                  )}
                </select>
              </div>
            )}

            {scope === "server" && (
              <div className="mt-2">
                <label htmlFor="server-picker" className="sr-only">
                  Select Server
                </label>
                <select
                  id="server-picker"
                  required
                  value={scopeId}
                  onChange={(e) => setScopeId(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
                >
                  {servers.length === 0 ? (
                    <option value="">No servers registered</option>
                  ) : (
                    servers.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.name} ({s.hostname})
                      </option>
                    ))
                  )}
                </select>
              </div>
            )}
          </div>

          <div className="space-y-3">
            <div>
              <label htmlFor="entry-value" className="block text-xs font-medium text-slate-300 mb-1">
                Value ({selectedCatalog?.value_kind === "port_or_range" ? "Port / Range" : "IP / CIDR"})
              </label>
              <input
                id="entry-value"
                required
                value={value}
                onChange={(e) => setValue(e.target.value)}
                placeholder={selectedCatalog?.example ?? "203.0.113.10"}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label htmlFor="action-select" className="block text-xs font-medium text-slate-300 mb-1">
                  Action
                </label>
                <select
                  id="action-select"
                  value={action}
                  onChange={(e) => setAction(e.target.value as "include" | "exclude")}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
                >
                  <option value="include">Include</option>
                  <option value="exclude">Exclude</option>
                </select>
              </div>
              <div>
                <label htmlFor="entry-label" className="block text-xs font-medium text-slate-300 mb-1">
                  Label (optional)
                </label>
                <input
                  id="entry-label"
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                  placeholder="Office VPN"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
                />
              </div>
            </div>
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={submitting}
            className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
          >
            <Plus className="h-4 w-4" />
            {submitting ? "Saving..." : "Add Entry"}
          </button>
        </div>
      </form>

      {/* Search & Entries table */}
      <div className="space-y-3">
        <div className="relative max-w-sm">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by set, IP/port, scope, or label..."
            className="w-full rounded-lg border border-slate-800 bg-slate-900 pl-9 pr-3 py-2 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
          <table className="min-w-full divide-y divide-slate-800 text-sm">
            <thead className="bg-slate-900 text-left text-xs uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3">Set</th>
                <th className="px-4 py-3">Scope</th>
                <th className="px-4 py-3">Action</th>
                <th className="px-4 py-3">Value</th>
                <th className="px-4 py-3">Label</th>
                <th className="px-4 py-3 text-right">Remove</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filteredEntries.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                    No set entries match your filter.
                  </td>
                </tr>
              ) : (
                filteredEntries.map((entry) => (
                  <tr key={entry.id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-2.5 font-mono text-xs text-indigo-300">
                      {entry.set_name}
                    </td>
                    <td className="px-4 py-2.5 text-xs text-slate-300">
                      {resolveScopeLabel(entry)}
                    </td>
                    <td className="px-4 py-2.5">
                      <span
                        className={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ${
                          entry.action === "include"
                            ? "bg-emerald-500/15 text-emerald-300"
                            : "bg-rose-500/15 text-rose-300"
                        }`}
                      >
                        {entry.action}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs text-white">
                      {entry.value}
                    </td>
                    <td className="px-4 py-2.5 text-xs text-slate-400">
                      {entry.label ?? "—"}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => setDeleteTarget(entry)}
                        aria-label={`Delete ${entry.value}`}
                        className="rounded-md p-1.5 text-slate-400 hover:bg-rose-500/15 hover:text-rose-300"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <ConfirmModal
        open={deleteTarget !== null}
        title="Delete Set Entry?"
        description={`Remove "${deleteTarget?.value ?? ""}" from ${deleteTarget?.set_name ?? ""}? Changes take effect after the next rollout.`}
        confirmLabel="Delete"
        danger
        busy={deleting}
        onConfirm={confirmDelete}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}
