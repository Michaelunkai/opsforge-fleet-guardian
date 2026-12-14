-- Migration 0001: snapshots, captured items and the audit chain.
CREATE TABLE snapshots (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    label       TEXT    NOT NULL,
    actor       TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    item_count  INTEGER NOT NULL,
    stats_json  TEXT    NOT NULL,
    warnings_json TEXT  NOT NULL DEFAULT '[]'
);

CREATE TABLE snapshot_items (
    snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    kind        TEXT    NOT NULL,
    address     TEXT    NOT NULL,
    value       TEXT,
    meta_json   TEXT    NOT NULL DEFAULT '{}',
    PRIMARY KEY (snapshot_id, address)
) WITHOUT ROWID;

CREATE INDEX idx_snapshot_items_address ON snapshot_items(address);
CREATE INDEX idx_snapshot_items_kind ON snapshot_items(snapshot_id, kind);

CREATE TABLE audit_log (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           INTEGER NOT NULL,
    actor        TEXT    NOT NULL,
    action       TEXT    NOT NULL,
    subject      TEXT    NOT NULL,
    details_json TEXT    NOT NULL,
    prev_hash    TEXT    NOT NULL,
    hash         TEXT    NOT NULL
);
