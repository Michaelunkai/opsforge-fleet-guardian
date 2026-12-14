-- Migration 0003: incidents raised by watchdogs.
CREATE TABLE incidents (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id       TEXT    NOT NULL,
    title         TEXT    NOT NULL,
    severity      TEXT    NOT NULL,
    state         TEXT    NOT NULL,
    first_seen    INTEGER NOT NULL,
    last_seen     INTEGER NOT NULL,
    resolved_at   INTEGER,
    occurrences   INTEGER NOT NULL DEFAULT 1,
    flaps         INTEGER NOT NULL DEFAULT 0,
    last_notified INTEGER,
    detail        TEXT    NOT NULL
);

CREATE UNIQUE INDEX idx_incidents_open ON incidents(rule_id) WHERE state = 'open';
CREATE INDEX idx_incidents_seen ON incidents(last_seen DESC);
