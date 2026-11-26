-- CyberSec IR database schema (SQLite).
-- Executed with CREATE ... IF NOT EXISTS, so starting the app is idempotent.

CREATE TABLE IF NOT EXISTS sites (
    site_id      TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    api_key_hash TEXT NOT NULL UNIQUE,
    created_at   TEXT NOT NULL,
    is_active    INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id       TEXT NOT NULL REFERENCES sites (site_id),
    event_type    TEXT NOT NULL,
    username      TEXT NOT NULL,
    source_ip     TEXT NOT NULL,
    occurred_at   TEXT NOT NULL,
    received_at   TEXT NOT NULL,
    metadata_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_site_time
    ON events (site_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_events_site_type_time
    ON events (site_id, event_type, occurred_at);

CREATE TABLE IF NOT EXISTS incidents (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id       TEXT NOT NULL REFERENCES sites (site_id),
    rule_name     TEXT NOT NULL,
    severity      TEXT NOT NULL,
    title         TEXT NOT NULL,
    description   TEXT NOT NULL,
    source_ip     TEXT,
    username      TEXT,
    category      TEXT NOT NULL DEFAULT 'credential_access',
    mitre_technique TEXT NOT NULL DEFAULT '',
    evidence_json TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'open',
    dedup_key     TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    resolved_at   TEXT
);

CREATE INDEX IF NOT EXISTS idx_incidents_site_time
    ON incidents (site_id, created_at);
CREATE INDEX IF NOT EXISTS idx_incidents_dedup
    ON incidents (dedup_key, created_at);
CREATE INDEX IF NOT EXISTS idx_incidents_status
    ON incidents (status, severity);
-- idx_incidents_category is created by db.init_db() after the migration, because
-- an older database does not have the category column yet when this file runs.
