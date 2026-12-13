use ironwall_shared::models::{ApplyMode, KernelEventKind};
use sqlx::FromRow;

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct ServerRecord {
    pub id: i64,
    pub name: String,
    pub hostname: String,
    pub agent_token_hash: String,
    pub ssh_port: i64,
    pub ssh_knock_port: i64,
    pub snmp_port: i64,
    pub enable_public_udp: bool,
    pub enable_port_knock: bool,
    pub enable_trap_ban: bool,
    pub active_revision: i64,
    pub desired_revision: i64,
    pub active_sha256: Option<String>,
    pub sync_status: String,
    pub last_error: Option<String>,
    pub last_seen_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewServer {
    pub name: String,
    pub hostname: String,
    pub agent_token_hash: String,
    pub ssh_port: u16,
    pub ssh_knock_port: u16,
    pub snmp_port: u16,
    pub enable_public_udp: bool,
    pub enable_port_knock: bool,
    pub enable_trap_ban: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct GroupRecord {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewGroup {
    pub name: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct SetEntryRecord {
    pub id: i64,
    pub scope: String,
    pub scope_id: Option<i64>,
    pub set_name: String,
    pub value: String,
    pub action: String,
    pub label: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewSetEntry {
    pub scope: String,
    pub scope_id: Option<i64>,
    pub set_name: String,
    pub value: String,
    pub action: String,
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct ConfigRevisionRecord {
    pub id: i64,
    pub server_id: i64,
    pub revision: i64,
    pub apply_mode: String,
    pub config_sha256: String,
    pub nftables_conf: Option<String>,
    pub deltas_json: String,
    pub signature_hex: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewConfigRevision {
    pub server_id: i64,
    pub revision: u64,
    pub apply_mode: ApplyMode,
    pub config_sha256: String,
    pub nftables_conf: Option<String>,
    pub deltas_json: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct AuditLogRecord {
    pub id: i64,
    pub actor: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub detail_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewAuditLog {
    pub actor: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub detail_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct TelemetrySnapshotRecord {
    pub id: i64,
    pub server_id: i64,
    pub active_revision: i64,
    pub banned_ips_json: String,
    pub banned_ipv6_json: String,
    pub knock_allowed_ips_json: String,
    pub knock_allowed_ipv6_json: String,
    pub reported_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewTelemetrySnapshot {
    pub server_id: i64,
    pub active_revision: u64,
    pub banned_ips_json: String,
    pub banned_ipv6_json: String,
    pub knock_allowed_ips_json: String,
    pub knock_allowed_ipv6_json: String,
    pub reported_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct SecurityEventRecord {
    pub id: i64,
    pub server_id: i64,
    pub kind: String,
    pub source_ip: String,
    pub dest_port: Option<i64>,
    pub observed_at: i64,
    pub raw_line: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewSecurityEvent {
    pub server_id: i64,
    pub kind: KernelEventKind,
    pub source_ip: String,
    pub dest_port: Option<u16>,
    pub observed_at: i64,
    pub raw_line: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct AdminUserRecord {
    pub id: i64,
    pub email: String,
    pub password_hash: String,
    pub is_active: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewAdminUser {
    pub email: String,
    pub password_hash: String,
}
