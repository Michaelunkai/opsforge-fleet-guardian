//! SQLite state store with versioned migrations.
//!
//! Everything durable lives here: snapshots, their items, rollback plans and
//! the audit chain. Migrations are numbered SQL files compiled into the binary
//! and applied in order inside a transaction; the applied version is recorded
//! so an upgrade is repeatable and a downgrade is refused, never guessed.

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

use crate::audit::{self, AuditEntry, AuditVerification, NewAuditEntry};
use crate::error::{OfgError, Result};
use crate::model::{CapturedItem, ItemKind, Snapshot, SnapshotId, SnapshotSummary};
use crate::rollback::RollbackPlan;
use crate::timefmt;

const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_init.sql")),
    (2, include_str!("../migrations/0002_plans.sql")),
    (3, include_str!("../migrations/0003_incidents.sql")),
    (4, include_str!("../migrations/0004_automation.sql")),
];

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    OfgError::store(format!("cannot create {}: {e}", parent.display()))
                })?;
            }
        }
        let conn = Connection::open(path)
            .map_err(|e| OfgError::store(format!("cannot open {}: {e}", path.display())))?;
        let mut store = Self { conn };
        store.prepare()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(|e| OfgError::store(e.to_string()))?;
        let mut store = Self { conn };
        store.prepare()?;
        Ok(store)
    }

    fn prepare(&mut self) -> Result<()> {
        // WAL keeps a reader (the dashboard) from blocking a writer (a
        // snapshot). busy_timeout covers the brief overlap.
        self.conn
            .execute_batch(
                "PRAGMA journal_mode = WAL;\nPRAGMA synchronous = NORMAL;\nPRAGMA foreign_keys = ON;\nPRAGMA busy_timeout = 5000;",
            )
            .map_err(|e| OfgError::store(format!("pragmas: {e}")))?;
        self.migrate()
    }

    pub fn migrate(&mut self) -> Result<()> {
        self.conn
            .execute_batch("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);")
            .map_err(|e| OfgError::store(format!("schema_migrations: {e}")))?;
        let current: i64 = self
            .conn
            .query_row("SELECT COALESCE(MAX(version), 0) FROM schema_migrations", [], |r| r.get(0))
            .map_err(|e| OfgError::store(e.to_string()))?;
        for (version, sql) in MIGRATIONS {
            if *version <= current {
                continue;
            }
            let tx = self
                .conn
                .transaction()
                .map_err(|e| OfgError::store(e.to_string()))?;
            tx.execute_batch(sql).map_err(|e| {
                OfgError::store(format!("migration {version} failed: {e}"))
            })?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                params![version, timefmt::now_unix()],
            )
            .map_err(|e| OfgError::store(e.to_string()))?;
            tx.commit().map_err(|e| OfgError::store(e.to_string()))?;
        }
        Ok(())
    }

    pub fn schema_version(&self) -> Result<i64> {
        self.conn
            .query_row("SELECT COALESCE(MAX(version), 0) FROM schema_migrations", [], |r| r.get(0))
            .map_err(|e| OfgError::store(e.to_string()))
    }

    pub fn insert_snapshot(
        &mut self,
        label: &str,
        actor: &str,
        items: &[CapturedItem],
        stats: &std::collections::BTreeMap<String, usize>,
        warnings: &[String],
    ) -> Result<SnapshotId> {
        let created_at = timefmt::now_unix();
        let stats_json = serde_json::to_string(stats)?;
        let warnings_json = serde_json::to_string(warnings)?;
        let tx = self.conn.transaction().map_err(|e| OfgError::store(e.to_string()))?;
        tx.execute(
            "INSERT INTO snapshots (label, actor, created_at, item_count, stats_json, warnings_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![label, actor, created_at, items.len() as i64, stats_json, warnings_json],
        )
        .map_err(|e| OfgError::store(format!("insert snapshot: {e}")))?;
        let id = tx.last_insert_rowid();
        {
            let mut statement = tx
                .prepare(
                    "INSERT INTO snapshot_items (snapshot_id, kind, address, value, meta_json)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(|e| OfgError::store(e.to_string()))?;
            for item in items {
                statement
                    .execute(params![
                        id,
                        item.kind.as_str(),
                        item.address,
                        item.value,
                        serde_json::to_string(&item.meta)?
                    ])
                    .map_err(|e| OfgError::store(format!("insert item {}: {e}", item.address)))?;
            }
        }
        tx.commit().map_err(|e| OfgError::store(e.to_string()))?;
        Ok(id)
    }

    pub fn load_snapshot(&self, id: SnapshotId) -> Result<Snapshot> {
        let (label, actor, created_at, stats_json, warnings_json) = self
            .conn
            .query_row(
                "SELECT label, actor, created_at, stats_json, warnings_json FROM snapshots WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| OfgError::store(e.to_string()))?
            .ok_or_else(|| OfgError::NotFound(format!("snapshot {id}")))?;

        let mut statement = self
            .conn
            .prepare(
                "SELECT kind, address, value, meta_json FROM snapshot_items
                 WHERE snapshot_id = ?1 ORDER BY address",
            )
            .map_err(|e| OfgError::store(e.to_string()))?;
        let rows = statement
            .query_map(params![id], |row| {
                let kind_raw: String = row.get(0)?;
                let meta_raw: String = row.get(3)?;
                Ok(CapturedItem {
                    kind: ItemKind::parse(&kind_raw).unwrap_or(ItemKind::RegistryValue),
                    address: row.get(1)?,
                    value: row.get(2)?,
                    meta: serde_json::from_str(&meta_raw).unwrap_or_default(),
                })
            })
            .map_err(|e| OfgError::store(e.to_string()))?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row.map_err(|e| OfgError::store(e.to_string()))?);
        }

        Ok(Snapshot {
            id,
            label,
            actor,
            created_at,
            items,
            stats: serde_json::from_str(&stats_json).unwrap_or_default(),
            warnings: serde_json::from_str(&warnings_json).unwrap_or_default(),
        })
    }

    pub fn list_snapshots(&self, limit: usize) -> Result<Vec<SnapshotSummary>> {
        let mut statement = self
            .conn
            .prepare(
                "SELECT id, label, actor, created_at, item_count, stats_json, warnings_json
                 FROM snapshots ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|e| OfgError::store(e.to_string()))?;
        let rows = statement
            .query_map(params![limit as i64], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                ))
            })
            .map_err(|e| OfgError::store(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, label, actor, created_at, item_count, stats_json, warnings_json) =
                row.map_err(|e| OfgError::store(e.to_string()))?;
            out.push(SnapshotSummary {
                id,
                label,
                actor,
                created_at,
                item_count: item_count as usize,
                stats: serde_json::from_str(&stats_json).unwrap_or_default(),
                warnings: serde_json::from_str::<Vec<String>>(&warnings_json)
                    .map(|w| w.len())
                    .unwrap_or(0),
            });
        }
        Ok(out)
    }

    pub fn latest_snapshot(&self) -> Result<Option<SnapshotSummary>> {
        Ok(self.list_snapshots(1)?.into_iter().next())
    }

    pub fn snapshot_count(&self) -> Result<usize> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM snapshots", [], |r| r.get(0))
            .map_err(|e| OfgError::store(e.to_string()))?;
        Ok(count as usize)
    }

    /// Keep the newest `keep` snapshots, delete the rest (items cascade).
    pub fn prune(&mut self, keep: usize) -> Result<usize> {
        let tx = self.conn.transaction().map_err(|e| OfgError::store(e.to_string()))?;
        let removed = tx
            .execute(
                "DELETE FROM snapshots WHERE id NOT IN (
                    SELECT id FROM snapshots ORDER BY id DESC LIMIT ?1
                 )",
                params![keep as i64],
            )
            .map_err(|e| OfgError::store(format!("prune: {e}")))?;
        tx.commit().map_err(|e| OfgError::store(e.to_string()))?;
        Ok(removed)
    }

    pub fn append_audit(&self, entry: NewAuditEntry) -> Result<AuditEntry> {
        audit::append(&self.conn, entry)
    }

    pub fn audit_entries(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        audit::list(&self.conn, limit, true)
    }

    pub fn verify_audit(&self) -> Result<AuditVerification> {
        audit::verify(&self.conn)
    }

    /// Write the whole chain as JSON lines. Returns the number of entries.
    pub fn export_audit(&self, path: &Path) -> Result<usize> {
        let entries = audit::list(&self.conn, usize::MAX, false)?;
        let mut body = String::new();
        for entry in &entries {
            body.push_str(&serde_json::to_string(entry)?);
            body.push('\n');
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, body)?;
        Ok(entries.len())
    }

    pub fn save_plan(&self, plan: &RollbackPlan) -> Result<()> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO rollback_plans
                 (plan_id, token, target_snapshot, base_snapshot, created_at, steps_json, notes_json, executed_at, outcome_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    plan.plan_id,
                    plan.token,
                    plan.target_snapshot,
                    plan.base_snapshot,
                    plan.created_at,
                    serde_json::to_string(&plan.steps)?,
                    serde_json::to_string(&plan.notes)?,
                    plan.executed_at,
                    plan.outcome.as_ref().map(serde_json::to_string).transpose()?,
                ],
            )
            .map_err(|e| OfgError::store(format!("save plan: {e}")))?;
        Ok(())
    }

    pub fn load_plan(&self, plan_id: &str) -> Result<RollbackPlan> {
        let row = self
            .conn
            .query_row(
                "SELECT plan_id, token, target_snapshot, base_snapshot, created_at, steps_json, notes_json, executed_at, outcome_json
                 FROM rollback_plans WHERE plan_id = ?1",
                params![plan_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, Option<i64>>(7)?,
                        row.get::<_, Option<String>>(8)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| OfgError::store(e.to_string()))?
            .ok_or_else(|| OfgError::NotFound(format!("plan {plan_id}")))?;

        let outcome = match row.8 {
            Some(raw) => Some(serde_json::from_str::<Value>(&raw).map_err(|e| {
                OfgError::store(format!("plan {plan_id} outcome is not valid JSON: {e}"))
            })?),
            None => None,
        };
        Ok(RollbackPlan {
            plan_id: row.0,
            token: row.1,
            target_snapshot: row.2,
            base_snapshot: row.3,
            created_at: row.4,
            steps: serde_json::from_str(&row.5)?,
            notes: serde_json::from_str(&row.6)?,
            executed_at: row.7,
            outcome,
        })
    }

    pub fn plans(&self, limit: usize) -> Result<Vec<RollbackPlan>> {
        let mut statement = self
            .conn
            .prepare("SELECT plan_id FROM rollback_plans ORDER BY created_at DESC LIMIT ?1")
            .map_err(|e| OfgError::store(e.to_string()))?;
        let ids: Vec<String> = statement
            .query_map(params![limit as i64], |row| row.get::<_, String>(0))
            .map_err(|e| OfgError::store(e.to_string()))?
            .collect::<std::result::Result<_, _>>()
            .map_err(|e| OfgError::store(e.to_string()))?;
        let mut out = Vec::new();
        for id in ids {
            out.push(self.load_plan(&id)?);
        }
        Ok(out)
    }
}

impl Store {
    pub fn open_incident(&self, rule_id: &str) -> Result<Option<crate::watchdog::Incident>> {
        let row = self
            .conn
            .query_row(
                "SELECT id, rule_id, title, severity, state, first_seen, last_seen, resolved_at,
                        occurrences, flaps, last_notified, detail
                 FROM incidents WHERE rule_id = ?1 AND state = 'open'",
                params![rule_id],
                map_incident,
            )
            .optional()
            .map_err(|e| OfgError::store(e.to_string()))?;
        Ok(row)
    }

    pub fn open_incident_row(
        &mut self,
        rule: &crate::watchdog::WatchRule,
        detail: &str,
        now: i64,
    ) -> Result<i64> {
        // A rule that reopened within the last hour is flapping, and the count
        // travels with the incident so an operator sees it immediately.
        let recent: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM incidents
                 WHERE rule_id = ?1 AND state = 'resolved' AND resolved_at >= ?2",
                params![rule.id, now - 3600],
                |row| row.get(0),
            )
            .map_err(|e| OfgError::store(e.to_string()))?;
        self.conn
            .execute(
                "INSERT INTO incidents
                   (rule_id, title, severity, state, first_seen, last_seen, occurrences, flaps,
                    last_notified, detail)
                 VALUES (?1, ?2, ?3, 'open', ?4, ?4, 1, ?5, ?4, ?6)",
                params![
                    rule.id,
                    rule.description_or_title(),
                    rule.severity,
                    now,
                    recent,
                    detail
                ],
            )
            .map_err(|e| OfgError::store(format!("open incident for {}: {e}", rule.id)))?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn touch_incident(&mut self, rule_id: &str, detail: &str, now: i64) -> Result<()> {
        self.conn
            .execute(
                "UPDATE incidents
                 SET last_seen = ?2, occurrences = occurrences + 1, detail = ?3
                 WHERE rule_id = ?1 AND state = 'open'",
                params![rule_id, now, detail],
            )
            .map_err(|e| OfgError::store(format!("touch incident {rule_id}: {e}")))?;
        Ok(())
    }

    pub fn mark_notified(&mut self, rule_id: &str, now: i64) -> Result<()> {
        self.conn
            .execute(
                "UPDATE incidents SET last_notified = ?2 WHERE rule_id = ?1 AND state = 'open'",
                params![rule_id, now],
            )
            .map_err(|e| OfgError::store(e.to_string()))?;
        Ok(())
    }

    pub fn resolve_incident(&mut self, rule_id: &str, now: i64) -> Result<()> {
        self.conn
            .execute(
                "UPDATE incidents SET state = 'resolved', resolved_at = ?2, detail = 'recovered'
                 WHERE rule_id = ?1 AND state = 'open'",
                params![rule_id, now],
            )
            .map_err(|e| OfgError::store(e.to_string()))?;
        self.append_audit(NewAuditEntry::new(
            "engine",
            "incident.resolve",
            rule_id,
            serde_json::json!({"at": now}),
        ))?;
        Ok(())
    }

    pub fn incidents(&self, only_open: bool, limit: usize) -> Result<Vec<crate::watchdog::Incident>> {
        let sql = if only_open {
            "SELECT id, rule_id, title, severity, state, first_seen, last_seen, resolved_at,
                    occurrences, flaps, last_notified, detail
             FROM incidents WHERE state = 'open' ORDER BY last_seen DESC LIMIT ?1"
        } else {
            "SELECT id, rule_id, title, severity, state, first_seen, last_seen, resolved_at,
                    occurrences, flaps, last_notified, detail
             FROM incidents ORDER BY last_seen DESC LIMIT ?1"
        };
        let mut statement = self
            .conn
            .prepare(sql)
            .map_err(|e| OfgError::store(e.to_string()))?;
        let rows = statement
            .query_map(params![limit as i64], map_incident)
            .map_err(|e| OfgError::store(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| OfgError::store(e.to_string()))?);
        }
        Ok(out)
    }
}

fn map_incident(row: &rusqlite::Row<'_>) -> rusqlite::Result<crate::watchdog::Incident> {
    Ok(crate::watchdog::Incident {
        id: row.get(0)?,
        rule_id: row.get(1)?,
        title: row.get(2)?,
        severity: row.get(3)?,
        state: row.get(4)?,
        first_seen: row.get(5)?,
        last_seen: row.get(6)?,
        resolved_at: row.get(7)?,
        occurrences: row.get(8)?,
        flaps: row.get(9)?,
        last_notified: row.get(10)?,
        detail: row.get(11)?,
    })
}

impl Store {
    pub fn automation_last_run(&self, rule_id: &str) -> Result<Option<i64>> {
        self.conn
            .query_row(
                "SELECT last_run FROM automation_state WHERE rule_id = ?1",
                params![rule_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| OfgError::store(e.to_string()))
    }

    pub fn record_automation_run(&mut self, rule_id: &str, at: i64, detail: &str) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO automation_state (rule_id, last_run, last_detail)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(rule_id) DO UPDATE SET last_run = ?2, last_detail = ?3",
                params![rule_id, at, detail],
            )
            .map_err(|e| OfgError::store(format!("record automation run: {e}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod store_tests {
    use super::*;
    use crate::model::{CapturedItem, ItemKind};
    use crate::rollback;
    use crate::safety::SafetyContract;
    use serde_json::json;

    fn item(address: &str, value: &str) -> CapturedItem {
        CapturedItem::present(ItemKind::RegistryValue, address, value)
    }

    #[test]
    fn migrations_are_versioned_and_repeatable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("fleet.db");
        {
            let store = Store::open(&path).expect("open");
            assert_eq!(store.schema_version().expect("version"), 4);
        }
        let mut store = Store::open(&path).expect("reopen");
        assert_eq!(store.schema_version().expect("version"), 4);
        store.migrate().expect("re-running migrations is a no-op");
        assert_eq!(store.schema_version().expect("version"), 4);
    }

    #[test]
    fn snapshot_round_trip_keeps_items_stats_and_warnings() {
        let mut store = Store::open_in_memory().expect("store");
        let items = vec![item("reg:HKCU\\X:A", "1"), item("reg:HKCU\\X:B", "2")];
        let stats = Snapshot::compute_stats(&items);
        let id = store
            .insert_snapshot("first", "test", &items, &stats, &["a warning".to_string()])
            .expect("insert");
        let loaded = store.load_snapshot(id).expect("load");
        assert_eq!(loaded.items.len(), 2);
        assert_eq!(loaded.stats["registry"], 2);
        assert_eq!(loaded.warnings, vec!["a warning".to_string()]);
        assert!(loaded.created_at > 0);
        assert_eq!(store.snapshot_count().expect("count"), 1);
    }

    #[test]
    fn prune_keeps_the_newest_snapshots() {
        let mut store = Store::open_in_memory().expect("store");
        let items = vec![item("reg:HKCU\\X:A", "1")];
        let stats = Snapshot::compute_stats(&items);
        for i in 0..5 {
            store.insert_snapshot(&format!("s{i}"), "test", &items, &stats, &[]).expect("insert");
        }
        let removed = store.prune(2).expect("prune");
        assert_eq!(removed, 3);
        let left = store.list_snapshots(10).expect("list");
        assert_eq!(left.len(), 2);
        assert_eq!(left[0].id, 5);
        assert_eq!(left[1].id, 4);
    }

    #[test]
    fn audit_chain_detects_an_edited_row() {
        let store = Store::open_in_memory().expect("store");
        for i in 0..5 {
            store
                .append_audit(NewAuditEntry::new("test", "step", format!("subject-{i}"), json!({"i": i})))
                .expect("append");
        }
        let before = store.verify_audit().expect("verify");
        assert!(before.ok, "{before:?}");
        assert_eq!(before.entries, 5);

        // Tamper with a row exactly as an attacker with database access would.
        store
            .conn
            .execute("UPDATE audit_log SET subject = 'edited' WHERE seq = 3", [])
            .expect("tamper");
        let after = store.verify_audit().expect("verify");
        assert!(!after.ok);
        assert_eq!(after.broken_at, Some(3));
    }

    #[test]
    fn audit_export_writes_one_json_line_per_entry() {
        let store = Store::open_in_memory().expect("store");
        for i in 0..3 {
            store
                .append_audit(NewAuditEntry::new("test", "step", format!("s{i}"), json!({})))
                .expect("append");
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let count = store.export_audit(&path).expect("export");
        assert_eq!(count, 3);
        let body = std::fs::read_to_string(&path).expect("read");
        assert_eq!(body.lines().count(), 3);
        assert!(body.contains("\"hash\""));
    }

    #[test]
    fn plans_round_trip_through_the_store() {
        let mut store = Store::open_in_memory().expect("store");
        let base_items = vec![item("reg:HKCU\\X:A", "1")];
        let target_items = vec![item("reg:HKCU\\X:A", "2")];
        let base = store
            .insert_snapshot("base", "test", &base_items, &Snapshot::compute_stats(&base_items), &[])
            .expect("insert base");
        let target = store
            .insert_snapshot("target", "test", &target_items, &Snapshot::compute_stats(&target_items), &[])
            .expect("insert target");
        let plan = rollback::build_plan(&mut store, &SafetyContract::with_defaults(), target, Some(base))
            .expect("build plan");
        let loaded = store.load_plan(&plan.plan_id).expect("load plan");
        assert_eq!(loaded.token, plan.token);
        assert_eq!(loaded.steps.len(), 1);
        assert_eq!(store.plans(10).expect("plans").len(), 1);
    }
}
