-- ALVAND Security Engine — database schema, migration 0001 (initial).
-- Managed by alvand_engine.db.connection; do not edit deployed databases by hand.

CREATE TABLE IF NOT EXISTS intel_records (
    id           TEXT PRIMARY KEY,           -- uuid4 hex
    record_type  TEXT NOT NULL CHECK (record_type IN
                 ('sha256','sha1','md5','url','domain','ipv4','ipv6')),
    value        TEXT NOT NULL,
    source       TEXT NOT NULL,
    source_ref   TEXT,                       -- official record id at the source
    first_seen   TEXT NOT NULL,              -- ISO-8601 UTC
    last_seen    TEXT NOT NULL,              -- ISO-8601 UTC
    collected_at TEXT NOT NULL,              -- ISO-8601 UTC
    license      TEXT,                       -- null = license not reviewed yet
    confidence   TEXT NOT NULL CHECK (confidence IN ('high','medium','low')),
    metadata     TEXT NOT NULL DEFAULT '{}', -- JSON object
    UNIQUE (record_type, value, source)
);

CREATE INDEX IF NOT EXISTS idx_intel_type_value ON intel_records (record_type, value);
CREATE INDEX IF NOT EXISTS idx_intel_source     ON intel_records (source);

CREATE TABLE IF NOT EXISTS update_history (
    id               INTEGER PRIMARY KEY,
    from_version     TEXT,
    to_version       TEXT NOT NULL,
    applied_at       TEXT NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('applied','rolled_back','failed')),
    records_added    INTEGER NOT NULL DEFAULT 0,
    records_updated  INTEGER NOT NULL DEFAULT 0,
    records_removed  INTEGER NOT NULL DEFAULT 0,
    details          TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS scan_history (
    id             TEXT PRIMARY KEY,           -- scan_id from the JSON report
    file_sha256    TEXT NOT NULL,
    file_name      TEXT,
    status         TEXT NOT NULL,
    classification TEXT,
    risk_score     INTEGER,
    report_json    TEXT NOT NULL,
    scanned_at     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scan_sha ON scan_history (file_sha256);
