import type {
  AuditLogItem,
  GroupItem,
  MeResponse,
  PreviewResponse,
  RuntimeResponse,
  ServerCredentials,
  ServerItem,
  SetCatalogItem,
  SetEntryItem,
} from "./types";

let currentCsrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  currentCsrfToken = token;
}

export class ApiRequestError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const headers = new Headers(options.headers);
  const method = (options.method ?? "GET").toUpperCase();
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if ((method === "POST" || method === "DELETE" || method === "PUT") && currentCsrfToken) {
    headers.set("X-CSRF-Token", currentCsrfToken);
  }

  const res = await fetch(path, {
    ...options,
    method,
    headers,
    credentials: "same-origin",
  });

  const text = await res.text();
  let parsed: unknown = {};
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { error: text };
    }
  }

  if (!res.ok) {
    const msg =
      typeof parsed === "object" &&
      parsed !== null &&
      "error" in parsed &&
      typeof (parsed as { error: unknown }).error === "string"
        ? (parsed as { error: string }).error
        : `Request failed with HTTP ${res.status}`;
    throw new ApiRequestError(res.status, msg);
  }

  return parsed as T;
}

export const api = {
  getMe: () => request<MeResponse>("/api/v1/admin/me"),
  login: (email: string, password: string) =>
    request<{ authenticated: boolean; email: string; csrf_token: string }>(
      "/api/v1/admin/login",
      {
        method: "POST",
        body: JSON.stringify({ email, password }),
      }
    ),
  logout: () =>
    request<{ ok: boolean }>("/api/v1/admin/logout", { method: "POST" }),
  listServers: () => request<{ servers: ServerItem[] }>("/api/v1/admin/servers"),
  registerServer: (payload: { name: string; hostname: string }) =>
    request<ServerCredentials>("/api/v1/admin/servers", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  rotateToken: (serverId: number) =>
    request<ServerCredentials>(
      `/api/v1/admin/servers/${serverId}/rotate-token`,
      { method: "POST" }
    ),
  listGroups: () => request<{ groups: GroupItem[] }>("/api/v1/admin/groups"),
  getSetCatalog: () =>
    request<{ sets: SetCatalogItem[] }>("/api/v1/admin/set-catalog"),
  listSets: () => request<{ entries: SetEntryItem[] }>("/api/v1/admin/sets"),
  createSetEntry: (payload: {
    scope: string;
    scope_id: number | null;
    set_name: string;
    value: string;
    action: string;
    label: string | null;
  }) =>
    request<{ entry: SetEntryItem }>("/api/v1/admin/sets", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteSetEntry: (entryId: number) =>
    request<{ deleted: boolean; id: number }>(`/api/v1/admin/sets/${entryId}`, {
      method: "DELETE",
    }),
  getPreview: (serverId: number) =>
    request<PreviewResponse>(`/api/v1/admin/servers/${serverId}/preview`),
  rollbackServer: (serverId: number, targetRevision: number) =>
    request<{ server_id: number; target_revision: number; new_revision: number }>(
      `/api/v1/admin/servers/${serverId}/rollback`,
      {
        method: "POST",
        body: JSON.stringify({ target_revision: targetRevision }),
      }
    ),
  rolloutCanary: (serverId: number) =>
    request<{ server_count: number; server_ids: number[] }>(
      "/api/v1/admin/rollout/canary",
      {
        method: "POST",
        body: JSON.stringify({ server_id: serverId }),
      }
    ),
  rolloutDeployAll: () =>
    request<{ server_count: number; server_ids: number[] }>(
      "/api/v1/admin/rollout/deploy-all",
      { method: "POST" }
    ),
  getRuntime: (serverId: number) =>
    request<RuntimeResponse>(`/api/v1/admin/servers/${serverId}/runtime`),
  runtimeUnban: (serverId: number, setName: string, ip: string) =>
    request<{ server_id: number; set_name: string; ip: string }>(
      `/api/v1/admin/servers/${serverId}/runtime/unban`,
      {
        method: "POST",
        body: JSON.stringify({ set_name: setName, ip }),
      }
    ),
  runtimePromote: (serverId: number, ip: string, label?: string) =>
    request<{ server_id: number; ip: string; label: string }>(
      `/api/v1/admin/servers/${serverId}/runtime/promote`,
      {
        method: "POST",
        body: JSON.stringify({ ip, label: label || null }),
      }
    ),
  listAuditLogs: (limit = 100) =>
    request<{ logs: AuditLogItem[] }>(
      `/api/v1/admin/audit-logs?limit=${limit}`
    ),
};
