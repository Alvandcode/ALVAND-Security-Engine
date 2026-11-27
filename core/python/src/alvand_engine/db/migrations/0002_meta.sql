-- ALVAND Security Engine — migration 0002: key/value meta table.
-- Holds the installed database version used by the update system.

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

INSERT OR IGNORE INTO meta (key, value) VALUES ('database_version', '0.2.0');
