export interface MeResponse {
  authenticated: boolean;
  email: string | null;
  csrf_token: string | null;
  google_sso_enabled: boolean;
  password_auth_enabled: boolean;
}

export interface ServerItem {
  id: number;
  name: string;
  hostname: string;
  group_id: number | null;
  group_name: string | null;
  ssh_port: number;
  ssh_knock_port: number;
  snmp_port: number;
  enable_public_udp: boolean;
  enable_port_knock: boolean;
  enable_trap_ban: boolean;
  desired_revision: number;
  sync_status: string;
  status_label: string;
  last_seen_at: number | null;
}

export interface ServerSettingsPayload {
  group_id?: number | null;
  ssh_port: number;
  ssh_knock_port: number;
  snmp_port: number;
  enable_public_udp: boolean;
  enable_port_knock: boolean;
  enable_trap_ban: boolean;
}

export interface ServerCredentials {
  server_id: number;
  server_name: string;
  hostname: string;
  server_token: string;
  pull_command: string;
}

export interface GroupItem {
  id: number;
  name: string;
  description: string | null;
  created_at: number;
}

export interface SetCatalogItem {
  key: string;
  label: string;
  description: string;
  value_kind: "ip_or_cidr" | "port_or_range";
  example: string;
  nft_sets: string[];
}

export interface SetEntryItem {
  id: number;
  scope: "global" | "group" | "server";
  scope_id: number | null;
  set_name: string;
  value: string;
  action: "include" | "exclude";
  label: string | null;
  created_at: number;
}

export interface RevisionItem {
  revision: number;
  apply_mode: string;
  config_sha256: string;
  created_at: number;
}

export interface PreviewResponse {
  server_id: number;
  server_name: string;
  rendered_conf: string;
  diff_lines: string[];
  revisions: RevisionItem[];
  has_unpublished_changes: boolean;
  published_revision: number | null;
}

export interface AuditLogItem {
  id: number;
  actor: string;
  action: string;
  target_type: string;
  target_id: string;
  detail_json: string;
  created_at: number;
}

export interface AdminUserItem {
  id: number;
  email: string;
  has_password: boolean;
  is_active: boolean;
  created_at: number;
}

export interface ToastMessage {
  id: number;
  kind: "success" | "error";
  text: string;
}
