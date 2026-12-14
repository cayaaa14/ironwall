import { useEffect, useState } from "react";
import { Copy, Check, RotateCcw } from "lucide-react";
import { api } from "../api";
import { ConfirmModal } from "../components/ConfirmModal";
import type { PreviewResponse, ServerItem } from "../types";

interface PreviewPageProps {
  servers: ServerItem[];
  selectedServerId: number | null;
  onSelectServer: (id: number) => void;
  notify: (kind: "success" | "error", text: string) => void;
}

export function PreviewPage({
  servers,
  selectedServerId,
  onSelectServer,
  notify,
}: PreviewPageProps) {
  const activeId = selectedServerId ?? servers[0]?.id ?? null;
  const [preview, setPreview] = useState<PreviewResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);
  const [rollbackRev, setRollbackRev] = useState<number | null>(null);
  const [rollingBack, setRollingBack] = useState(false);

  async function loadPreview(id: number) {
    setLoading(true);
    try {
      const data = await api.getPreview(id);
      setPreview(data);
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Failed to load preview");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (activeId !== null) {
      void loadPreview(activeId);
    }
  }, [activeId]);

  async function copyConf() {
    if (!preview) return;
    try {
      await navigator.clipboard.writeText(preview.rendered_conf);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
      notify("success", "Copied nftables.conf to clipboard.");
    } catch {
      notify("error", "Clipboard access unavailable.");
    }
  }

  async function handleRollback() {
    if (activeId === null || rollbackRev === null) return;
    setRollingBack(true);
    try {
      const res = await api.rollbackServer(activeId, rollbackRev);
      notify(
        "success",
        `Rolled back to revision ${res.target_revision} (staged as revision ${res.new_revision}).`
      );
      setRollbackRev(null);
      await loadPreview(activeId);
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Rollback failed");
    } finally {
      setRollingBack(false);
    }
  }

  if (servers.length === 0) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-slate-400">
        Register a server first to preview its rendered nftables.conf and revision diff.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Preview, Diff & Rollback</h2>
          <p className="text-sm text-slate-400">
            Inspect pending config changes and roll back to any signed revision.
          </p>
        </div>
        <select
          aria-label="Select server for preview"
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

      {loading || !preview ? (
        <div className="text-sm text-slate-400">Loading preview...</div>
      ) : (
        <>
          {/* Colored Diff Viewer */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <h3 className="text-sm font-semibold text-white mb-3">
              Pending Diff — {preview.server_name}
            </h3>
            {preview.diff_lines.length === 0 ? (
              <p className="text-xs text-slate-400">
                No changes compared to the latest staged revision.
              </p>
            ) : (
              <pre
                data-testid="diff-viewer"
                className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs leading-5"
              >
                {preview.diff_lines.map((line, idx) => {
                  const cls = line.startsWith("+")
                    ? "bg-emerald-500/15 text-emerald-300"
                    : line.startsWith("-")
                    ? "bg-rose-500/15 text-rose-300"
                    : "text-slate-400";
                  return (
                    <div key={idx} className={`px-2 ${cls}`}>
                      {line}
                    </div>
                  );
                })}
              </pre>
            )}
          </div>

          {/* Rendered nftables.conf */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-white">Rendered nftables.conf</h3>
              <button
                type="button"
                onClick={copyConf}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
              >
                {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? "Copied" : "Copy"}
              </button>
            </div>
            <pre className="max-h-96 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-200">
              {preview.rendered_conf}
            </pre>
          </div>

          {/* Revision History */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800">
              <h3 className="text-sm font-semibold text-white">Revision History</h3>
            </div>
            <table className="min-w-full divide-y divide-slate-800 text-sm">
              <thead className="bg-slate-900 text-left text-xs uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Revision</th>
                  <th className="px-4 py-2.5">Apply Mode</th>
                  <th className="px-4 py-2.5">SHA-256</th>
                  <th className="px-4 py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {preview.revisions.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                      No revisions staged yet.
                    </td>
                  </tr>
                ) : (
                  preview.revisions.map((rev) => (
                    <tr key={rev.revision}>
                      <td className="px-4 py-2.5 font-mono text-white">rev {rev.revision}</td>
                      <td className="px-4 py-2.5 text-xs text-slate-300">{rev.apply_mode}</td>
                      <td className="px-4 py-2.5 font-mono text-xs text-slate-400">
                        {rev.config_sha256.slice(0, 16)}…
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        <button
                          type="button"
                          onClick={() => setRollbackRev(rev.revision)}
                          className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-xs text-amber-200 hover:bg-amber-500/20"
                        >
                          <RotateCcw className="h-3.5 w-3.5" />
                          Rollback
                        </button>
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
        open={rollbackRev !== null}
        title={`Rollback to Revision ${rollbackRev ?? ""}?`}
        description="A new monotonically increasing revision containing the target snapshot will be signed and staged for this server."
        confirmLabel="Confirm Rollback"
        danger
        busy={rollingBack}
        onConfirm={handleRollback}
        onCancel={() => setRollbackRev(null)}
      />
    </div>
  );
}
