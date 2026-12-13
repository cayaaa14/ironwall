PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL,
    agent_token_hash TEXT NOT NULL,
    ssh_port INTEGER NOT NULL DEFAULT 22,
    ssh_knock_port INTEGER NOT NULL DEFAULT 2222,
    snmp_port INTEGER NOT NULL DEFAULT 161,
    enable_public_udp INTEGER NOT NULL DEFAULT 0,
    enable_port_knock INTEGER NOT NULL DEFAULT 1,
    enable_trap_ban INTEGER NOT NULL DEFAULT 1,
    active_revision INTEGER NOT NULL DEFAULT 0,
    last_seen_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS server_groups (
    server_id INTEGER NOT NULL,
    group_id INTEGER NOT NULL,
    PRIMARY KEY (server_id, group_id),
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE,
    FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS set_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL CHECK (scope IN ('global', 'group', 'server')),
    scope_id INTEGER,
    set_name TEXT NOT NULL,
    value TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('include', 'exclude')),
    label TEXT,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE INDEX IF NOT EXISTS idx_set_entries_scope
    ON set_entries (scope, scope_id, set_name);

CREATE TABLE IF NOT EXISTS config_revisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    apply_mode TEXT NOT NULL CHECK (apply_mode IN ('full_reload', 'set_delta')),
    config_sha256 TEXT NOT NULL,
    nftables_conf TEXT,
    deltas_json TEXT NOT NULL DEFAULT '[]',
    signature_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    UNIQUE (server_id, revision),
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS telemetry_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    active_revision INTEGER NOT NULL,
    banned_ips_json TEXT NOT NULL DEFAULT '[]',
    banned_ipv6_json TEXT NOT NULL DEFAULT '[]',
    knock_allowed_ips_json TEXT NOT NULL DEFAULT '[]',
    knock_allowed_ipv6_json TEXT NOT NULL DEFAULT '[]',
    reported_at INTEGER NOT NULL,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_telemetry_server_time
    ON telemetry_snapshots (server_id, reported_at DESC);

CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('knock_ok', 'internal_deny', 'trap_ban')),
    source_ip TEXT NOT NULL,
    dest_port INTEGER,
    observed_at INTEGER NOT NULL,
    raw_line TEXT,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_security_events_server_time
    ON security_events (server_id, observed_at DESC);
