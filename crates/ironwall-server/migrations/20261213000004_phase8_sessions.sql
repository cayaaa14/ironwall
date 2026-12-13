-- Phase 8: Persistent SQLite session store for admin sessions and OIDC PKCE state

CREATE TABLE IF NOT EXISTS web_sessions (
    id TEXT PRIMARY KEY NOT NULL,
    data BLOB NOT NULL,
    expiry_date INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_web_sessions_expiry ON web_sessions (expiry_date);
