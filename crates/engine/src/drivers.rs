//! Driver inventory and backup.
//!
//! A backup is a plain JSON document: every driver service with its image path,
//! start type, driver kind and delayed-start flag, plus the machine name and the
//! capture time. It is written to disk and reloadable, so a support session can
//! diff two backups or hand one to a human without the tool installed.
//!
//! What this does NOT do: it does not copy `.sys` files, does not install or
//! roll back a driver binary, and does not read the file version resource. The
//! start type is what the time machine can restore; the binary stays the
//! operator's decision. That gap is stated in PROGRESS.md, not hidden here.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{OfgError, Result};
use crate::model::{CapturedItem, ItemKind};
use crate::registry;
use crate::services;
use crate::timefmt;

pub const BACKUP_SCHEMA: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverRecord {
    /// Service key name, e.g. `disk` or `nvlddmkm`.
    pub name: String,
    pub display: String,
    pub image_path: Option<String>,
    pub start_type: String,
    pub driver_type: String,
    pub delayed_auto_start: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverBackup {
    pub schema: u32,
    pub created_at: i64,
    pub computer: String,
    pub driver_count: usize,
    pub drivers: Vec<DriverRecord>,
    /// Sources that could not be read. A backup with warnings is still a
    /// backup; a backup that pretended to be complete would not be.
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl DriverBackup {
    pub fn find(&self, name: &str) -> Option<&DriverRecord> {
        self.drivers.iter().find(|d| d.name.eq_ignore_ascii_case(name))
    }
}

fn image_path(name: &str) -> Option<String> {
    registry::read_address(&format!(
        "reg:HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}:ImagePath"
    ))
    .ok()
    .flatten()
    .map(|(value, _)| value)
}

fn delayed_auto_start(name: &str) -> bool {
    matches!(
        registry::read_address(&format!(
            "reg:HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}:DelayedAutoStart"
        )),
        Ok(Some((value, _))) if value.trim() == "1"
    )
}

fn record(item: &CapturedItem) -> DriverRecord {
    let name = item.address.trim_start_matches("drv:").to_string();
    DriverRecord {
        display: item
            .meta_get("display")
            .unwrap_or_default()
            .to_string(),
        image_path: image_path(&name),
        start_type: item.value.clone().unwrap_or_else(|| "unknown".to_string()),
        driver_type: item
            .meta_get("kind")
            .unwrap_or("unknown")
            .to_string(),
        delayed_auto_start: delayed_auto_start(&name),
        name,
    }
}

/// Capture every driver on this machine into a backup document.
pub fn collect() -> DriverBackup {
    let (items, warnings) = services::capture();
    let mut drivers: Vec<DriverRecord> = items
        .iter()
        .filter(|item| item.kind == ItemKind::Driver)
        .map(record)
        .collect();
    drivers.sort_by(|a, b| a.name.cmp(&b.name));
    DriverBackup {
        schema: BACKUP_SCHEMA,
        created_at: timefmt::now_unix(),
        computer: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".to_string()),
        driver_count: drivers.len(),
        drivers,
        warnings,
    }
}

pub fn save(backup: &DriverBackup, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let body = serde_json::to_string_pretty(backup)?;
    std::fs::write(path, body)?;
    Ok(())
}

pub fn load(path: &Path) -> Result<DriverBackup> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| OfgError::invalid(format!("cannot read {}: {e}", path.display())))?;
    let backup: DriverBackup = serde_json::from_str(&raw)
        .map_err(|e| OfgError::invalid(format!("{} is not a driver backup: {e}", path.display())))?;
    if backup.schema != BACKUP_SCHEMA {
        return Err(OfgError::invalid(format!(
            "{} uses backup schema {} but this build reads {}",
            path.display(),
            backup.schema,
            BACKUP_SCHEMA
        )));
    }
    Ok(backup)
}

/// Compare a backup with the live machine. Read-only: it reports, it does not
/// change anything.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverDrift {
    pub name: String,
    pub in_backup: Option<String>,
    pub live: Option<String>,
    pub kind: String,
}

pub fn compare(backup: &DriverBackup) -> Vec<DriverDrift> {
    let live = collect();
    let mut drift = Vec::new();
    for record in &backup.drivers {
        match live.find(&record.name) {
            None => drift.push(DriverDrift {
                name: record.name.clone(),
                in_backup: Some(record.start_type.clone()),
                live: None,
                kind: "missing".to_string(),
            }),
            Some(current) if current.start_type != record.start_type => drift.push(DriverDrift {
                name: record.name.clone(),
                in_backup: Some(record.start_type.clone()),
                live: Some(current.start_type.clone()),
                kind: "start-type".to_string(),
            }),
            Some(_) => {}
        }
    }
    for record in &live.drivers {
        if backup.find(&record.name).is_none() {
            drift.push(DriverDrift {
                name: record.name.clone(),
                in_backup: None,
                live: Some(record.start_type.clone()),
                kind: "new".to_string(),
            });
        }
    }
    drift.sort_by(|a, b| a.name.cmp(&b.name));
    drift
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_backup_round_trips_through_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("drivers.json");
        let backup = DriverBackup {
            schema: BACKUP_SCHEMA,
            created_at: 1,
            computer: "TEST".to_string(),
            driver_count: 1,
            drivers: vec![DriverRecord {
                name: "disk".to_string(),
                display: "Disk Driver".to_string(),
                image_path: Some("\\SystemRoot\\System32\\drivers\\disk.sys".to_string()),
                start_type: "boot".to_string(),
                driver_type: "kernel-driver".to_string(),
                delayed_auto_start: false,
            }],
            warnings: vec![],
        };
        save(&backup, &path).expect("save");
        let loaded = load(&path).expect("load");
        assert_eq!(loaded, backup);
        assert!(loaded.find("DISK").is_some());
    }

    #[test]
    fn a_foreign_file_is_rejected_with_a_reason() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("notadrivers.json");
        std::fs::write(&path, "{\"hello\":true}").expect("write");
        let error = load(&path).expect_err("must reject");
        assert!(error.to_string().contains("not a driver backup"), "{error}");
    }

    #[cfg(windows)]
    #[test]
    fn captures_the_real_driver_set() {
        let backup = collect();
        assert!(backup.driver_count > 100, "got {}", backup.driver_count);
        assert_eq!(backup.driver_count, backup.drivers.len());
        // The disk driver exists on every Windows box and has an image path.
        let disk = backup.find("disk").expect("disk driver present");
        assert!(disk.image_path.is_some(), "{disk:?}");
        assert!(!disk.display.is_empty());
    }
}
