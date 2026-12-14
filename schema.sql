-- SentinelLite schema

CREATE TABLE IF NOT EXISTS events (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    channel             TEXT    NOT NULL,
    record_id           INTEGER NOT NULL,          -- EventRecordID from Windows
    event_id            INTEGER NOT NULL,
    timestamp           TEXT    NOT NULL,          -- UTC, ISO 8601
    host                TEXT,
    user                TEXT,
    source_ip           TEXT,
    workstation         TEXT,
    logon_type          TEXT,
    image               TEXT,
    command_line        TEXT,
    parent_image        TEXT,
    parent_command_line TEXT,
    dest_ip             TEXT,
    dest_port           INTEGER,
    target_object       TEXT,                      -- registry key (Sysmon 12/13/14)
    event_data          TEXT,                      -- all original fields as JSON
    raw_xml             TEXT,                      -- original event, for investigations
    UNIQUE (channel, record_id)                    -- prevents duplicates on re-collect
);

CREATE INDEX IF NOT EXISTS idx_events_time     ON events (timestamp);
CREATE INDEX IF NOT EXISTS idx_events_eid      ON events (event_id);
CREATE INDEX IF NOT EXISTS idx_events_srcip    ON events (source_ip);
CREATE INDEX IF NOT EXISTS idx_events_user     ON events (user);

CREATE TABLE IF NOT EXISTS alerts (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id          TEXT NOT NULL,
    rule_name        TEXT NOT NULL,
    severity         TEXT NOT NULL,
    mitre_technique  TEXT,
    created_at       TEXT NOT NULL,
    group_key        TEXT,                         -- e.g. the source IP or user that triggered it
    description      TEXT,
    event_ids        TEXT                          -- JSON list of supporting events.id values
);

CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts (rule_id, group_key, created_at);

CREATE TABLE IF NOT EXISTS checkpoints (
    channel         TEXT PRIMARY KEY,
    last_record_id  INTEGER NOT NULL
);
