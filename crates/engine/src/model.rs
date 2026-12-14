//! Domain model shared by every transport.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub type SnapshotId = i64;

/// What kind of machine state an item is.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum ItemKind {
    RegistryValue,
    Service,
    Driver,
    EnvVar,
    StartupItem,
    ScheduledTask,
}

impl ItemKind {
    pub const ALL: [ItemKind; 6] = [
        ItemKind::RegistryValue,
        ItemKind::Service,
        ItemKind::Driver,
        ItemKind::EnvVar,
        ItemKind::StartupItem,
        ItemKind::ScheduledTask,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ItemKind::RegistryValue => "registry",
            ItemKind::Service => "service",
            ItemKind::Driver => "driver",
            ItemKind::EnvVar => "env",
            ItemKind::StartupItem => "startup",
            ItemKind::ScheduledTask => "task",
        }
    }

    /// Accepts both the short name (`registry`) and the serde name
    /// (`registry-value`) so CLI filters and stored rows agree.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "registry" | "registry-value" | "reg" => Some(ItemKind::RegistryValue),
            "service" | "services" | "svc" => Some(ItemKind::Service),
            "driver" | "drivers" | "drv" => Some(ItemKind::Driver),
            "env" | "environment" | "env-var" => Some(ItemKind::EnvVar),
            "startup" | "startup-item" => Some(ItemKind::StartupItem),
            "task" | "tasks" | "scheduled-task" => Some(ItemKind::ScheduledTask),
            _ => None,
        }
    }
}

/// One captured piece of state.
///
/// `address` is the canonical key. It is unique inside a snapshot and is what
/// the diff, the rollback plan and the audit trail all refer to:
///
/// * registry value: `reg:HKCU\Path\To\Key:ValueName` (`:(default)` for the
///   unnamed value) and `reg:HKCU\Path\To\Key` as an existence marker
/// * service: `svc:Spooler`, value is the start type (`auto`, `manual`, ...)
/// * driver: `drv:disk`, value is the start type
/// * environment: `env:user:NAME` / `env:machine:NAME`
/// * startup: `startup:HKLM-Run:Name`
/// * scheduled task: `task:\Microsoft\Windows\Path\Name`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedItem {
    pub kind: ItemKind,
    pub address: String,
    /// `None` means "absent": the object did not exist when captured.
    pub value: Option<String>,
    #[serde(default)]
    pub meta: BTreeMap<String, String>,
}

impl CapturedItem {
    pub fn new(kind: ItemKind, address: impl Into<String>) -> Self {
        Self {
            kind,
            address: address.into(),
            value: None,
            meta: BTreeMap::new(),
        }
    }

    pub fn present(kind: ItemKind, address: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            kind,
            address: address.into(),
            value: Some(value.into()),
            meta: BTreeMap::new(),
        }
    }

    pub fn with_meta(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.meta.insert(key.into(), value.into());
        self
    }

    /// Everything the diff compares: the value plus the meta keys that carry
    /// meaning (currently `state` and `kind`). Display-only meta such as
    /// `display` is excluded so a renamed service is not reported as drift.
    pub fn signature(&self) -> String {
        let mut out = String::new();
        match &self.value {
            Some(v) => out.push_str(v),
            None => out.push_str("<absent>"),
        }
        for key in ["state", "kind"] {
            if let Some(v) = self.meta.get(key) {
                out.push('\u{1f}');
                out.push_str(key);
                out.push('=');
                out.push_str(v);
            }
        }
        out
    }

    pub fn meta_get(&self, key: &str) -> Option<&str> {
        self.meta.get(key).map(|s| s.as_str())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub id: SnapshotId,
    pub label: String,
    pub actor: String,
    pub created_at: i64,
    pub items: Vec<CapturedItem>,
    pub stats: BTreeMap<String, usize>,
    /// Non-fatal problems from capture (a source that was unavailable, a key
    /// that could not be read). Surfaced in the UI; never swallowed.
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl Snapshot {
    pub fn item(&self, address: &str) -> Option<&CapturedItem> {
        self.items.iter().find(|i| i.address == address)
    }

    pub fn items_of(&self, kind: ItemKind) -> impl Iterator<Item = &CapturedItem> {
        self.items.iter().filter(move |i| i.kind == kind)
    }

    pub fn count_of(&self, kind: ItemKind) -> usize {
        self.items_of(kind).count()
    }

    /// Item counts per kind, used by the snapshot listing and the UI tabs.
    pub fn compute_stats(items: &[CapturedItem]) -> BTreeMap<String, usize> {
        let mut stats: BTreeMap<String, usize> = BTreeMap::new();
        for item in items {
            *stats.entry(item.kind.as_str().to_string()).or_insert(0) += 1;
        }
        stats.insert("total".to_string(), items.len());
        stats
    }

    pub fn summary(&self) -> SnapshotSummary {
        SnapshotSummary {
            id: self.id,
            label: self.label.clone(),
            actor: self.actor.clone(),
            created_at: self.created_at,
            item_count: self.items.len(),
            stats: self.stats.clone(),
            warnings: self.warnings.len(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotSummary {
    pub id: SnapshotId,
    pub label: String,
    pub actor: String,
    pub created_at: i64,
    pub item_count: usize,
    pub stats: BTreeMap<String, usize>,
    pub warnings: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_ignore_display_only_meta() {
        let a = CapturedItem::present(ItemKind::Service, "svc:Spooler", "auto")
            .with_meta("display", "Print Spooler")
            .with_meta("state", "running");
        let b = CapturedItem::present(ItemKind::Service, "svc:Spooler", "auto")
            .with_meta("display", "Print Spooler (renamed)")
            .with_meta("state", "running");
        assert_eq!(a.signature(), b.signature());

        let c = CapturedItem::present(ItemKind::Service, "svc:Spooler", "disabled")
            .with_meta("state", "stopped");
        assert_ne!(a.signature(), c.signature());
    }

    #[test]
    fn stats_count_every_kind_and_a_total() {
        let items = vec![
            CapturedItem::present(ItemKind::Service, "svc:a", "auto"),
            CapturedItem::present(ItemKind::Service, "svc:b", "manual"),
            CapturedItem::present(ItemKind::EnvVar, "env:user:PATH", "C:\\"),
            CapturedItem::new(ItemKind::RegistryValue, "reg:HKCU\\X"),
        ];
        let stats = Snapshot::compute_stats(&items);
        assert_eq!(stats["service"], 2);
        assert_eq!(stats["env"], 1);
        assert_eq!(stats["registry"], 1);
        assert_eq!(stats["total"], 4);
    }

    #[test]
    fn kinds_parse_from_cli_words() {
        for (word, kind) in [
            ("registry", ItemKind::RegistryValue),
            ("registry-value", ItemKind::RegistryValue),
            ("svc", ItemKind::Service),
            ("Drivers", ItemKind::Driver),
            ("env", ItemKind::EnvVar),
            ("startup", ItemKind::StartupItem),
            ("task", ItemKind::ScheduledTask),
        ] {
            assert_eq!(ItemKind::parse(word), Some(kind), "{word}");
        }
        assert_eq!(ItemKind::parse("nonsense"), None);
    }
}
