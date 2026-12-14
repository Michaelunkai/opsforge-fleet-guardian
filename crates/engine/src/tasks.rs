//! Scheduled task inventory.
//!
//! The Task Scheduler registers every task under
//! `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree`,
//! so the inventory is a registry walk: deterministic, no COM, no popups.
//! Task definitions (triggers, actions, XML) are not captured yet; PROGRESS.md
//! says so instead of guessing.

use crate::model::{CapturedItem, ItemKind};
use crate::registry;

pub const TASK_TREE_KEY: &str =
    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree";

pub fn capture() -> (Vec<CapturedItem>, Vec<String>) {
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let spec = format!("{TASK_TREE_KEY}\\**");
    match registry::capture_spec(&spec) {
        Ok(captured) => {
            let prefix = format!("reg:{TASK_TREE_KEY}");
            for item in captured {
                // Only key markers describe a task; per-task values are a GUID
                // table, not operator-meaningful state.
                if item.value.as_deref() != Some("exists") {
                    continue;
                }
                let Some(relative) = item.address.strip_prefix(&prefix) else {
                    continue;
                };
                let relative = relative.trim_start_matches('\\');
                if relative.is_empty() {
                    continue;
                }
                items.push(
                    CapturedItem::present(ItemKind::ScheduledTask, format!("task:{relative}"), "present")
                        .with_meta("task_path", relative),
                );
            }
        }
        Err(e) => warnings.push(format!("task tree unreadable: {e}")),
    }
    if items.is_empty() && warnings.is_empty() {
        warnings.push(
            "task tree returned no tasks; this Windows build may keep them elsewhere".to_string(),
        );
    }
    (items, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn captures_real_tasks() {
        let (items, warnings) = capture();
        assert!(
            items.len() > 5,
            "expected the built-in task tree, got {}: {warnings:?}",
            items.len()
        );
        assert!(items.iter().all(|i| i.address.starts_with("task:")));
        assert!(items.iter().all(|i| i.value.as_deref() == Some("present")));
    }
}
