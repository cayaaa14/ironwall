import { useEffect, useState } from "react";
import { api } from "../api";
import type { AuditLogItem } from "../types";

interface AuditPageProps {
  notify: (kind: "success" | "error", text: string) => void;
}

export function AuditPage({ notify }: AuditPageProps) {
  const [logs, setLogs] = useState<AuditLogItem[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .listAuditLogs(100)
      .then((res) => setLogs(res.logs))
      .catch((err) =>
        notify("error", err instanceof Error ? err.message : "Failed to load audit logs")
      )
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-2xl font-bold text-white">Audit Logs</h2>
        <p className="text-sm text-slate-400">
          Immutable log of operator logins, set mutations, rollouts, token rotations, and rollbacks.
        </p>
      </div>

      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
        <table className="min-w-full divide-y divide-slate-800 text-sm">
          <thead className="bg-slate-900 text-left text-xs uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-3">Timestamp</th>
              <th className="px-4 py-3">Actor</th>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Target</th>
              <th className="px-4 py-3">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {loading ? (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-400">
                  Loading audit logs...
                </td>
              </tr>
            ) : logs.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                  No audit entries yet.
                </td>
              </tr>
            ) : (
              logs.map((log) => (
                <tr key={log.id} className="hover:bg-slate-800/40">
                  <td className="px-4 py-2.5 font-mono text-xs text-slate-400 whitespace-nowrap">
                    {new Date(log.created_at * 1000).toISOString()}
                  </td>
                  <td className="px-4 py-2.5 text-xs text-white">{log.actor}</td>
                  <td className="px-4 py-2.5 font-mono text-xs text-indigo-300">
                    {log.action}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs text-slate-300">
                    {log.target_type}:{log.target_id}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs text-slate-400 max-w-md truncate">
                    {log.detail_json}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
