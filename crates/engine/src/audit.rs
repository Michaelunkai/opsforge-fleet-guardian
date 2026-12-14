//! Tamper-evident audit log.
//!
//! Append-only and hash chained: each entry stores the hash of the previous
//! entry plus a canonical serialisation of its own fields. Editing or removing
//! a row breaks the chain, and `verify` reports the first broken sequence
//! number. The table has no update or delete path in this crate.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use rusqlite::{params, Connection, OptionalExtension};

use crate::error::Result;
use crate::timefmt;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AuditEntry {
    pub seq: i64,
    pub ts: i64,
    pub actor: String,
    pub action: String,
    pub subject: String,
    pub details: Value,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Clone, Debug)]
pub struct NewAuditEntry {
    pub actor: String,
    pub action: String,
    pub subject: String,
    pub details: Value,
}

impl NewAuditEntry {
    pub fn new(
        actor: impl Into<String>,
        action: impl Into<String>,
        subject: impl Into<String>,
        details: Value,
    ) -> Self {
        Self {
            actor: actor.into(),
            action: action.into(),
            subject: subject.into(),
            details,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditVerification {
    pub entries: i64,
    pub ok: bool,
    pub broken_at: Option<i64>,
    pub head_hash: Option<String>,
    pub expected: Option<String>,
    pub actual: Option<String>,
}

fn sha256_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn entry_hash(
    prev_hash: &str,
    seq: i64,
    ts: i64,
    actor: &str,
    action: &str,
    subject: &str,
    details: &Value,
) -> String {
    // serde_json's default map is ordered by key, so this serialisation is
    // stable for the same input.
    let canonical = serde_json::json!({
        "seq": seq,
        "ts": ts,
        "actor": actor,
        "action": action,
        "subject": subject,
        "details": details,
    });
    let body = serde_json::to_string(&canonical).unwrap_or_default();
    sha256_hex(&format!("{prev_hash}\n{body}"))
}

pub fn head_hash(conn: &Connection) -> Result<String> {
    let hash: Option<String> = conn
        .query_row("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1", [], |row| row.get(0))
        .optional()?;
    Ok(hash.unwrap_or_else(|| GENESIS.to_string()))
}

pub fn append(conn: &Connection, entry: NewAuditEntry) -> Result<AuditEntry> {
    let prev = head_hash(conn)?;
    let ts = timefmt::now_unix();
    let seq: i64 = conn.query_row(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM audit_log",
        [],
        |row| row.get(0),
    )?;
    let hash = entry_hash(&prev, seq, ts, &entry.actor, &entry.action, &entry.subject, &entry.details);
    conn.execute(
        "INSERT INTO audit_log (seq, ts, actor, action, subject, details_json, prev_hash, hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            seq,
            ts,
            entry.actor,
            entry.action,
            entry.subject,
            serde_json::to_string(&entry.details)?,
            prev,
            hash
        ],
    )?;
    Ok(AuditEntry {
        seq,
        ts,
        actor: entry.actor,
        action: entry.action,
        subject: entry.subject,
        details: entry.details,
        prev_hash: prev,
        hash,
    })
}

pub fn list(conn: &Connection, limit: usize, newest_first: bool) -> Result<Vec<AuditEntry>> {
    let order = if newest_first { "DESC" } else { "ASC" };
    let mut statement = conn.prepare(&format!(
        "SELECT seq, ts, actor, action, subject, details_json, prev_hash, hash
         FROM audit_log ORDER BY seq {order} LIMIT ?1"
    ))?;
    let rows = statement.query_map(params![limit as i64], |row| {
        let details_raw: String = row.get(5)?;
        Ok(AuditEntry {
            seq: row.get(0)?,
            ts: row.get(1)?,
            actor: row.get(2)?,
            action: row.get(3)?,
            subject: row.get(4)?,
            details: serde_json::from_str(&details_raw).unwrap_or(Value::Null),
            prev_hash: row.get(6)?,
            hash: row.get(7)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub fn verify(conn: &Connection) -> Result<AuditVerification> {
    let mut statement = conn.prepare(
        "SELECT seq, ts, actor, action, subject, details_json, prev_hash, hash
         FROM audit_log ORDER BY seq ASC",
    )?;
    let rows = statement.query_map([], |row| {
        let details_raw: String = row.get(5)?;
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            details_raw,
            row.get::<_, String>(6)?,
            row.get::<_, String>(7)?,
        ))
    })?;

    let mut prev = GENESIS.to_string();
    let mut entries = 0i64;
    for row in rows {
        let (seq, ts, actor, action, subject, details_raw, stored_prev, stored_hash) = row?;
        entries += 1;
        let details: Value = serde_json::from_str(&details_raw).unwrap_or(Value::Null);
        let expected = entry_hash(&prev, seq, ts, &actor, &action, &subject, &details);
        if stored_prev != prev || expected != stored_hash {
            return Ok(AuditVerification {
                entries,
                ok: false,
                broken_at: Some(seq),
                head_hash: Some(stored_hash),
                expected: Some(expected),
                actual: Some(stored_prev),
            });
        }
        prev = stored_hash;
    }

    Ok(AuditVerification {
        entries,
        ok: true,
        broken_at: None,
        head_hash: Some(prev),
        expected: None,
        actual: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_are_stable_and_chain_sensitive() {
        let details = serde_json::json!({"b": 2, "a": 1});
        let h1 = entry_hash(GENESIS, 1, 100, "michael", "test", "x", &details);
        let h2 = entry_hash(GENESIS, 1, 100, "michael", "test", "x", &details);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
        let h3 = entry_hash(&h1, 2, 100, "michael", "test", "x", &details);
        assert_ne!(h1, h3);
    }
}
