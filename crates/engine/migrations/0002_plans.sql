-- Migration 0002: stored rollback plans and their outcomes.
CREATE TABLE rollback_plans (
    plan_id        TEXT PRIMARY KEY,
    token          TEXT    NOT NULL,
    target_snapshot INTEGER NOT NULL,
    base_snapshot  INTEGER NOT NULL,
    created_at     INTEGER NOT NULL,
    steps_json     TEXT    NOT NULL,
    notes_json     TEXT    NOT NULL DEFAULT '[]',
    executed_at    INTEGER,
    outcome_json   TEXT
);
