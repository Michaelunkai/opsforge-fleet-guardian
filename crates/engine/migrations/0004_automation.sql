-- Migration 0004: state for automation rules.
CREATE TABLE automation_state (
    rule_id     TEXT PRIMARY KEY,
    last_run    INTEGER NOT NULL,
    last_detail TEXT    NOT NULL DEFAULT ''
);
