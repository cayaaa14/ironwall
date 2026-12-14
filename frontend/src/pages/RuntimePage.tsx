import { useEffect, useState } from "react";
import { ShieldOff, ArrowUpRight } from "lucide-react";
import { api } from "../api";
import { ConfirmModal } from "../components/ConfirmModal";
import type { RuntimeResponse, ServerItem } from "../types";

interface RuntimePageProps {
  servers: ServerItem[];
  selectedServerId: number | null;
  onSelectServer: (id: number) => void;
  notify: (kind: "success" | "error", text: string) => void;
}

export function RuntimePage({
  servers,
  selectedServerId,
  onSelectServer,
  notify,
}: RuntimePageProps) {
  const activeId = selectedServerId ?? servers[0]?.id ?? null;
  const [runtime, setRuntime] = useState<RuntimeResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [unbanTarget, setUnbanTarget] = useState<{ setName: string; ip: string } | null>(null);
  const [busy, setBusy] = useState(false);

  async function loadRuntime(id: number) {
    setLoading(true);
    try {
      const data = await api.getRuntime(id);
      setRuntime(data);
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Failed to load runtime telemetry");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (activeId !== null) {
      void loadRuntime(activeId);
    }
  }, [activeId]);

  async function confirmUnban() {
    if (activeId === null || !unbanTarget) return;
    setBusy(true);
    try {
      await api.runtimeUnban(activeId, unbanTarget.setName, unbanTarget.ip);
      notify("success", `Staged removal of ${unbanTarget.ip} from ${unbanTarget.setName}.`);
      setUnbanTarget(null);
      await loadRuntime(activeId);
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Failed to stage unban");
    } finally {
      setBusy(false);
    }
  }

  async function handlePromote(ip: string) {
    if (activeId === null) return;
    try {
      await api.runtimePromote(activeId, ip);
      notify("success", `Promoted ${ip} to internal_client_ips and staged rollout.`);
      await loadRuntime(activeId);
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Promote failed");
    }
  }

  if (servers.length === 0) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-slate-400">
        Register a server first to inspect live banned IPs, port knocks, and security events.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Runtime Telemetry</h2>
          <p className="text-sm text-slate-400">
            Live dynamic nftables sets and kernel security events reported by the node agent.
          </p>
        </div>
        <select
          aria-label="Select server for runtime telemetry"
          value={activeId ?? ""}
          onChange={(e) => onSelectServer(Number(e.target.value))}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white"
        >
          {servers.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name} ({s.hostname})
            </option>
          ))}
        </select>
      </div>

      {loading || !runtime ? (
        <div className="text-sm text-slate-400">Loading telemetry...</div>
      ) : (
        <>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            {[
              { title: "Banned IPv4 (banned_ips)", setName: "banned_ips", items: runtime.banned_ips },
              { title: "Banned IPv6 (banned_ipv6)", setName: "banned_ipv6", items: runtime.banned_ipv6 },
              {
                title: "Active Port Knocks (knock_allowed_ips)",
                setName: "knock_allowed_ips",
                items: runtime.knock_allowed_ips,
              },
            ].map((panel) => (
              <div
                key={panel.setName}
                className="rounded-xl border border-slate-800 bg-slate-900/70 p-4"
              >
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">
                  {panel.title}
                </h3>
                {panel.items.length === 0 ? (
                  <p className="text-xs text-slate-500">None currently active.</p>
                ) : (
                  <ul className="space-y-2">
                    {panel.items.map((ip) => (
                      <li
                        key={ip}
                        className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950 px-3 py-2"
                      >
                        <span className="font-mono text-xs text-white">{ip}</span>
                        <button
                          type="button"
                          onClick={() => setUnbanTarget({ setName: panel.setName, ip })}
                          className="inline-flex items-center gap-1 rounded bg-rose-500/15 px-2 py-1 text-xs text-rose-300 hover:bg-rose-500/25"
                        >
                          <ShieldOff className="h-3 w-3" />
                          {panel.setName.startsWith("banned") ? "Unban" : "Revoke"}
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800">
              <h3 className="text-sm font-semibold text-white">Security Events</h3>
            </div>
            <table className="min-w-full divide-y divide-slate-800 text-sm">
              <thead className="bg-slate-900 text-left text-xs uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Event</th>
                  <th className="px-4 py-2.5">Source IP</th>
                  <th className="px-4 py-2.5">Dest Port</th>
                  <th className="px-4 py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {runtime.security_events.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                      No kernel security events recorded.
                    </td>
                  </tr>
                ) : (
                  runtime.security_events.map((ev) => (
                    <tr key={ev.id}>
                      <td className="px-4 py-2.5 font-mono text-xs text-amber-300">{ev.kind}</td>
                      <td className="px-4 py-2.5 font-mono text-xs text-white">{ev.source_ip}</td>
                      <td className="px-4 py-2.5 font-mono text-xs text-slate-300">
                        {ev.dest_port ?? "—"}
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        {ev.kind === "internal_deny" && (
                          <button
                            type="button"
                            onClick={() => handlePromote(ev.source_ip)}
                            className="inline-flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-xs text-emerald-200 hover:bg-emerald-500/25"
                          >
                            <ArrowUpRight className="h-3.5 w-3.5" />
                            Promote to internal_client_ips
                          </button>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </>
      )}

      <ConfirmModal
        open={unbanTarget !== null}
        title="Remove IP from Runtime Set?"
        description={`Stage a SetDelta removal for ${unbanTarget?.ip ?? ""} from ${unbanTarget?.setName ?? ""}.`}
        confirmLabel="Confirm"
        danger
        busy={busy}
        onConfirm={confirmUnban}
        onCancel={() => setUnbanTarget(null)}
      />
    </div>
  );
}
