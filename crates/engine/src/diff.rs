//! Diff engine.
//!
//! Compares two snapshots by address and labels every change with a severity,
//! a risk, whether a rollback can restore it, and - when the pattern is
//! recognisable - a likely cause. The cause strings are heuristics over this
//! machine's own data, never a claim about what a human did.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::model::{CapturedItem, ItemKind, Snapshot};
use crate::safety::SafetyContract;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChangeKind {
    Added,
    Removed,
    Changed,
}

impl ChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeKind::Added => "added",
            ChangeKind::Removed => "removed",
            ChangeKind::Changed => "changed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DiffEntry {
    pub kind: ItemKind,
    pub address: String,
    pub change: ChangeKind,
    pub old: Option<String>,
    pub new: Option<String>,
    pub severity: Severity,
    pub risk: String,
    pub rollbackable: bool,
    pub protected: bool,
    pub note: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiffSummary {
    pub total: usize,
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
    pub by_severity: BTreeMap<String, usize>,
    pub by_kind: BTreeMap<String, usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SnapshotDiff {
    pub from: i64,
    pub to: i64,
    pub entries: Vec<DiffEntry>,
    pub summary: DiffSummary,
    /// Plain-language hypotheses about what produced the changes.
    pub likely_causes: Vec<String>,
}

impl SnapshotDiff {
    pub fn grouped(&self) -> BTreeMap<&'static str, Vec<&DiffEntry>> {
        let mut map: BTreeMap<&'static str, Vec<&DiffEntry>> = BTreeMap::new();
        for entry in &self.entries {
            map.entry(entry.kind.as_str()).or_default().push(entry);
        }
        map
    }

    pub fn highest_severity(&self) -> Option<Severity> {
        self.entries.iter().map(|e| e.severity).max()
    }
}

fn is_path_var(address: &str) -> bool {
    address.eq_ignore_ascii_case("env:user:PATH") || address.eq_ignore_ascii_case("env:machine:PATH")
}

fn item_protected(kind: ItemKind, address: &str, contract: &SafetyContract) -> bool {
    match kind {
        ItemKind::Service | ItemKind::Driver => address
            .split_once(':')
            .map(|(_, name)| contract.is_protected_service(name))
            .unwrap_or(false),
        _ => contract.is_protected_registry(address),
    }
}

fn classify(
    kind: ItemKind,
    change: ChangeKind,
    _old: Option<&str>,
    new: Option<&str>,
    address: &str,
    contract: &SafetyContract,
) -> (Severity, &'static str, bool, Option<String>) {
    let protected = match kind {
        ItemKind::Service | ItemKind::Driver => address
            .split_once(':')
            .map(|(_, name)| contract.is_protected_service(name))
            .unwrap_or(false),
        _ => contract.is_protected_registry(address),
    };

    match kind {
        ItemKind::Service | ItemKind::Driver => {
            if change == ChangeKind::Changed && new == Some("disabled") {
                return (
                    Severity::High,
                    "a service or driver was disabled",
                    true,
                    Some("a start type was disabled; this is what optimisation tools and manual troubleshooting do".to_string()),
                );
            }
            if change == ChangeKind::Changed {
                return (Severity::High, "a service or driver start type changed", true, None);
            }
            (
                Severity::Medium,
                "a service or driver was added or removed",
                change == ChangeKind::Added,
                None,
            )
        }
        ItemKind::EnvVar => {
            if is_path_var(address) {
                return (
                    Severity::High,
                    "PATH changed: new commands resolve differently",
                    true,
                    Some("an installer or a manual edit modified PATH".to_string()),
                );
            }
            (Severity::Medium, "an environment variable changed", true, None)
        }
        ItemKind::StartupItem => (
            if change == ChangeKind::Added { Severity::Medium } else { Severity::Low },
            "an autostart entry was added or removed",
            false,
            if change == ChangeKind::Added {
                Some("installed software registered itself to start with Windows".to_string())
            } else {
                None
            },
        ),
        ItemKind::ScheduledTask => (
            Severity::Medium,
            "a scheduled task was added or removed",
            false,
            None,
        ),
        ItemKind::RegistryValue => {
            if protected {
                return (
                    Severity::Critical,
                    "security posture value changed",
                    false,
                    Some("a security setting changed; OpsForge reports it but never writes it".to_string()),
                );
            }
            if change == ChangeKind::Changed {
                (Severity::Low, "a watched registry value changed", true, None)
            } else {
                (Severity::Low, "a watched registry key or value appeared or disappeared", true, None)
            }
        }
    }
}

pub fn diff(older: &Snapshot, newer: &Snapshot, contract: &SafetyContract) -> SnapshotDiff {
    let mut entries = Vec::new();
    let mut by_address: BTreeMap<&str, &CapturedItem> = BTreeMap::new();
    for item in &older.items {
        by_address.insert(item.address.as_str(), item);
    }

    for item in &newer.items {
        match by_address.remove(item.address.as_str()) {
            Some(before) => {
                if before.signature() != item.signature() {
                    let (severity, risk, rollbackable, note) = classify(
                        item.kind,
                        ChangeKind::Changed,
                        before.value.as_deref(),
                        item.value.as_deref(),
                        &item.address,
                        contract,
                    );
                    entries.push(DiffEntry {
                        kind: item.kind,
                        address: item.address.clone(),
                        change: ChangeKind::Changed,
                        old: before.value.clone(),
                        new: item.value.clone(),
                        severity,
                        risk: risk.to_string(),
                        rollbackable,
                        protected: item_protected(item.kind, &item.address, contract),
                        note,
                    });
                }
            }
            None => {
                let (severity, risk, rollbackable, note) = classify(
                    item.kind,
                    ChangeKind::Added,
                    None,
                    item.value.as_deref(),
                    &item.address,
                    contract,
                );
                entries.push(DiffEntry {
                    kind: item.kind,
                    address: item.address.clone(),
                    change: ChangeKind::Added,
                    old: None,
                    new: item.value.clone(),
                    severity,
                    risk: risk.to_string(),
                    rollbackable,
                    protected: item_protected(item.kind, &item.address, contract),
                    note,
                });
            }
        }
    }

    for item in by_address.values() {
        let (severity, risk, rollbackable, note) = classify(
            item.kind,
            ChangeKind::Removed,
            item.value.as_deref(),
            None,
            &item.address,
            contract,
        );
        entries.push(DiffEntry {
            kind: item.kind,
            address: item.address.clone(),
            change: ChangeKind::Removed,
            old: item.value.clone(),
            new: None,
            severity,
            risk: risk.to_string(),
            rollbackable,
            protected: item_protected(item.kind, &item.address, contract),
            note,
        });
    }

    entries.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.address.cmp(&b.address)));

    let mut summary = DiffSummary {
        total: entries.len(),
        ..DiffSummary::default()
    };
    for entry in &entries {
        match entry.change {
            ChangeKind::Added => summary.added += 1,
            ChangeKind::Removed => summary.removed += 1,
            ChangeKind::Changed => summary.changed += 1,
        }
        *summary
            .by_severity
            .entry(entry.severity.as_str().to_string())
            .or_insert(0) += 1;
        *summary
            .by_kind
            .entry(entry.kind.as_str().to_string())
            .or_insert(0) += 1;
    }

    SnapshotDiff {
        from: older.id,
        to: newer.id,
        likely_causes: infer_causes(&entries),
        entries,
        summary,
    }
}

fn infer_causes(entries: &[DiffEntry]) -> Vec<String> {
    let mut causes = Vec::new();
    let drivers = entries
        .iter()
        .filter(|e| e.kind == ItemKind::Driver && e.change != ChangeKind::Removed)
        .count();
    let services = entries
        .iter()
        .filter(|e| e.kind == ItemKind::Service && e.change == ChangeKind::Changed)
        .count();
    let startup = entries
        .iter()
        .filter(|e| e.kind == ItemKind::StartupItem && e.change == ChangeKind::Added)
        .count();
    let path_changed = entries.iter().any(|e| is_path_var(&e.address));

    if drivers > 0 && services > 0 {
        causes.push(format!(
            "{drivers} driver(s) plus {services} service start-type change(s) suggests a driver installation or update"
        ));
    } else if drivers > 0 {
        causes.push(format!("{drivers} driver item(s) appeared or changed: likely a driver install"));
    } else if services > 0 {
        causes.push(format!(
            "{services} service start-type change(s) without a new driver: likely a manual change or an optimisation tool"
        ));
    }
    if startup > 0 && path_changed {
        causes.push(format!(
            "{startup} new autostart entr(y/ies) and a PATH change suggests newly installed software"
        ));
    } else if startup > 0 {
        causes.push(format!("{startup} new autostart entr(y/ies) suggests newly installed software"));
    } else if path_changed {
        causes.push("PATH changed on its own: likely a manual edit or an installer that did not add autostart".to_string());
    }
    causes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(id: i64, items: Vec<CapturedItem>) -> Snapshot {
        Snapshot {
            id,
            label: format!("s{id}"),
            actor: "test".to_string(),
            created_at: 0,
            items,
            stats: BTreeMap::new(),
            warnings: Vec::new(),
        }
    }

    fn contract() -> SafetyContract {
        SafetyContract::with_defaults()
    }

    #[test]
    fn detects_added_removed_and_changed() {
        let a = snap(
            1,
            vec![
                CapturedItem::present(ItemKind::Service, "svc:Spooler", "auto"),
                CapturedItem::present(ItemKind::EnvVar, "env:user:FOO", "one"),
                CapturedItem::present(ItemKind::RegistryValue, "reg:HKCU\\X:V", "keep"),
            ],
        );
        let b = snap(
            2,
            vec![
                CapturedItem::present(ItemKind::Service, "svc:Spooler", "disabled"),
                CapturedItem::present(ItemKind::EnvVar, "env:user:FOO", "two"),
                CapturedItem::present(ItemKind::StartupItem, "startup:HKCU-Run:New", "app.exe"),
            ],
        );
        let d = diff(&a, &b, &contract());
        assert_eq!(d.summary.total, 4);
        assert!(d.entries.iter().any(|e| e.change == ChangeKind::Removed && e.address == "reg:HKCU\\X:V"));
        assert!(d.entries.iter().any(|e| e.change == ChangeKind::Added && e.kind == ItemKind::StartupItem));
        let spooler = d.entries.iter().find(|e| e.address == "svc:Spooler").expect("spooler entry");
        assert_eq!(spooler.change, ChangeKind::Changed);
        assert_eq!(spooler.severity, Severity::High);
        assert!(spooler.rollbackable);
    }

    #[test]
    fn empty_diff_when_nothing_changed() {
        let a = snap(1, vec![CapturedItem::present(ItemKind::RegistryValue, "reg:HKCU\\X:V", "same")]);
        let d = diff(&a, &a, &contract());
        assert_eq!(d.summary.total, 0);
        assert!(d.likely_causes.is_empty());
        assert!(d.highest_severity().is_none());
    }

    #[test]
    fn path_change_is_high_and_explained() {
        let a = snap(1, vec![CapturedItem::present(ItemKind::EnvVar, "env:user:PATH", "C:\\A")]);
        let b = snap(2, vec![CapturedItem::present(ItemKind::EnvVar, "env:user:PATH", "C:\\A;C:\\B")]);
        let d = diff(&a, &b, &contract());
        assert_eq!(d.entries[0].severity, Severity::High);
        assert!(d.likely_causes.iter().any(|c| c.contains("PATH")));
    }

    #[test]
    fn protected_service_marked_unrollbackable() {
        let a = snap(1, vec![CapturedItem::present(ItemKind::Service, "svc:RpcSs", "auto")]);
        let b = snap(2, vec![CapturedItem::present(ItemKind::Service, "svc:RpcSs", "manual")]);
        let d = diff(&a, &b, &contract());
        assert_eq!(d.entries[0].severity, Severity::High);
        assert!(d.entries[0].protected);
    }

    #[test]
    fn grouping_keeps_every_entry() {
        let a = snap(1, vec![]);
        let b = snap(
            2,
            vec![
                CapturedItem::present(ItemKind::Service, "svc:A", "auto"),
                CapturedItem::present(ItemKind::Driver, "drv:B", "manual"),
                CapturedItem::present(ItemKind::EnvVar, "env:user:C", "1"),
            ],
        );
        let d = diff(&a, &b, &contract());
        let grouped = d.grouped();
        assert_eq!(grouped.len(), 3);
        assert_eq!(grouped.values().map(|v| v.len()).sum::<usize>(), 3);
    }
}
