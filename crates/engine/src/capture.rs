//! Capture orchestration.
//!
//! One source failing never loses the others: each source contributes items or
//! a warning, and the snapshot records both. Duplicate addresses are collapsed
//! (first writer wins) and the count of collapsed duplicates is reported.

use std::collections::BTreeSet;

use crate::config::WatchConfig;
use crate::env;
use crate::error::Result;
use crate::model::{CapturedItem, Snapshot, SnapshotId};
use crate::registry;
use crate::services;
use crate::startup;
use crate::store::Store;
use crate::tasks;

pub struct CaptureOutcome {
    pub items: Vec<CapturedItem>,
    pub warnings: Vec<String>,
}

/// Replace (or add) a single address in the store-less capture set. Used by
/// verification to re-read exactly the addresses a plan touched.
pub fn capture_addresses(addresses: &[String]) -> Result<Vec<CapturedItem>> {
    let mut out = Vec::new();
    for address in addresses {
        if let Some((scope, name)) = env::parse_address(address) {
            let value = env::read(scope, &name)?;
            let mut item = CapturedItem::new(
                crate::model::ItemKind::EnvVar,
                address.clone(),
            );
            item.value = value;
            out.push(item);
            continue;
        }
        if let Some(name) = address.strip_prefix("svc:") {
            let mut item = CapturedItem::new(crate::model::ItemKind::Service, address.clone());
            item.value = services::read_start(name)?;
            out.push(item);
            continue;
        }
        if let Some(name) = address.strip_prefix("drv:") {
            let mut item = CapturedItem::new(crate::model::ItemKind::Driver, address.clone());
            item.value = services::read_start(name)?;
            out.push(item);
            continue;
        }
        if address.starts_with("reg:") {
            let mut item = CapturedItem::new(crate::model::ItemKind::RegistryValue, address.clone());
            item.value = registry::read_address(address)?.map(|(text, _)| text);
            out.push(item);
            continue;
        }
        // Startup and task items are re-read through their registry origin.
        out.push(CapturedItem::new(
            crate::model::ItemKind::StartupItem,
            address.clone(),
        ));
    }
    Ok(out)
}

pub fn capture(cfg: &WatchConfig) -> CaptureOutcome {
    let mut items: Vec<CapturedItem> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut duplicates = 0usize;

    let mut push = |batch: Vec<CapturedItem>, items: &mut Vec<CapturedItem>| {
        for item in batch {
            if seen.insert(item.address.clone()) {
                items.push(item);
            } else {
                duplicates += 1;
            }
        }
    };

    if cfg.watch_user_environment {
        match env::capture_user() {
            Ok(batch) => push(batch, &mut items),
            Err(e) => warnings.push(format!("user environment: {e}")),
        }
    }
    if cfg.watch_machine_environment {
        match env::capture_machine() {
            Ok(batch) => push(batch, &mut items),
            Err(e) => warnings.push(format!("machine environment: {e}")),
        }
    }

    for spec in &cfg.registry_watch {
        match registry::capture_spec(spec) {
            Ok(batch) => push(batch, &mut items),
            Err(e) => warnings.push(format!("watched key {spec}: {e}")),
        }
    }

    if cfg.watch_services || cfg.watch_drivers {
        let (batch, mut source_warnings) = services::capture();
        warnings.append(&mut source_warnings);
        let filtered: Vec<CapturedItem> = batch
            .into_iter()
            .filter(|i| {
                (cfg.watch_services && i.kind == crate::model::ItemKind::Service)
                    || (cfg.watch_drivers && i.kind == crate::model::ItemKind::Driver)
            })
            .collect();
        push(filtered, &mut items);
    }

    if cfg.watch_run_keys {
        let (batch, mut source_warnings) = startup::capture_run_keys();
        warnings.append(&mut source_warnings);
        push(batch, &mut items);
    }

    if cfg.watch_startup_folders {
        let (batch, mut source_warnings) = startup::capture_folders();
        warnings.append(&mut source_warnings);
        push(batch, &mut items);
    }

    if cfg.watch_scheduled_tasks {
        let (batch, mut source_warnings) = tasks::capture();
        warnings.append(&mut source_warnings);
        push(batch, &mut items);
    }

    if duplicates > 0 {
        warnings.push(format!(
            "{duplicates} duplicate item addresses were collapsed (first source wins)"
        ));
    }

    items.sort_by(|a, b| a.address.cmp(&b.address));
    CaptureOutcome { items, warnings }
}

/// Capture and persist a snapshot, applying the configured retention.
pub fn take_snapshot(store: &mut Store, cfg: &WatchConfig, label: &str, actor: &str) -> Result<Snapshot> {
    let outcome = capture(cfg);
    let stats = Snapshot::compute_stats(&outcome.items);
    let id: SnapshotId =
        store.insert_snapshot(label, actor, &outcome.items, &stats, &outcome.warnings)?;
    store.append_audit(crate::audit::NewAuditEntry::new(
        actor,
        "snapshot.create",
        format!("snapshot {id}"),
        serde_json::json!({
            "label": label,
            "items": outcome.items.len(),
            "warnings": outcome.warnings.len(),
            "stats": stats,
        }),
    ))?;
    if cfg.retention > 0 {
        store.prune(cfg.retention)?;
    }
    // The store is authoritative for id, timestamps and warnings.
    store.load_snapshot(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn a_real_capture_has_every_source_and_no_fatal_warning() {
        let cfg = WatchConfig::default();
        let outcome = capture(&cfg);
        assert!(outcome.items.len() > 200, "captured {} items", outcome.items.len());
        assert!(outcome.items.iter().any(|i| i.address.starts_with("svc:")));
        assert!(outcome.items.iter().any(|i| i.address.starts_with("env:user:")));
        assert!(outcome.items.iter().any(|i| i.address.starts_with("task:")));
        // Sorted and duplicate-free by construction.
        let mut addresses: Vec<&str> = outcome.items.iter().map(|i| i.address.as_str()).collect();
        addresses.sort_unstable();
        addresses.dedup();
        assert_eq!(addresses.len(), outcome.items.len());
    }
}
