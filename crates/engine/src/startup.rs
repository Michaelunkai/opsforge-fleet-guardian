//! Autostart inventory: the Run/RunOnce keys and the two Startup folders.
//!
//! Run entries are captured with a `startup:` address for readability, and
//! each one carries the `reg:` address it came from in its meta so rollback
//! uses the single registry write path.

use crate::model::{CapturedItem, ItemKind};
use crate::registry;

struct RunScope {
    scope: &'static str,
    key: &'static str,
}

const RUN_SCOPES: &[RunScope] = &[
    RunScope { scope: "HKCU-Run", key: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" },
    RunScope { scope: "HKCU-RunOnce", key: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" },
    RunScope { scope: "HKLM-Run", key: "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" },
    RunScope { scope: "HKLM-RunOnce", key: "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" },
    RunScope { scope: "HKLM-Run32", key: "HKLM\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run" },
    RunScope { scope: "HKCU-Run32", key: "HKCU\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run" },
];

pub fn capture_run_keys() -> (Vec<CapturedItem>, Vec<String>) {
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    for entry in RUN_SCOPES {
        match registry::capture_spec(entry.key) {
            Ok(captured) => {
                for item in captured {
                    let Ok((_, _, Some(name))) = registry::split_address(&item.address) else {
                        continue;
                    };
                    items.push(
                        CapturedItem::present(
                            ItemKind::StartupItem,
                            format!("startup:{}:{}", entry.scope, name),
                            item.value.unwrap_or_default(),
                        )
                        .with_meta("registry_address", item.address)
                        .with_meta("scope", entry.scope),
                    );
                }
            }
            Err(e) => warnings.push(format!("{} unreadable: {e}", entry.key)),
        }
    }
    (items, warnings)
}

fn folder_items(folder: &str, scope: &str) -> (Vec<CapturedItem>, Option<String>) {
    let mut items = Vec::new();
    let path = std::path::Path::new(folder);
    if !path.is_dir() {
        return (items, None);
    }
    match std::fs::read_dir(path) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                items.push(
                    CapturedItem::present(
                        ItemKind::StartupItem,
                        format!("startup:{scope}:{name}"),
                        "present",
                    )
                    .with_meta("size", size.to_string())
                    .with_meta("folder", folder),
                );
            }
        }
        Err(e) => return (items, Some(format!("startup folder {folder} unreadable: {e}"))),
    }
    (items, None)
}

pub fn capture_folders() -> (Vec<CapturedItem>, Vec<String>) {
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut folders: Vec<(String, &'static str)> = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        folders.push((
            format!("{appdata}\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
            "user-folder",
        ));
    }
    if let Ok(programdata) = std::env::var("PROGRAMDATA") {
        folders.push((
            format!("{programdata}\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp"),
            "common-folder",
        ));
    }
    for (folder, scope) in folders {
        let (found, warning) = folder_items(&folder, scope);
        items.extend(found);
        if let Some(w) = warning {
            warnings.push(w);
        }
    }
    (items, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn captures_run_keys_without_failing() {
        let (items, warnings) = capture_run_keys();
        assert!(warnings.is_empty(), "{warnings:?}");
        // Every item must point back at a registry value we can roll back.
        for item in &items {
            assert!(item.address.starts_with("startup:"));
            assert!(item.meta.contains_key("registry_address"));
        }
    }

    #[cfg(windows)]
    #[test]
    fn captures_startup_folders() {
        let (_items, warnings) = capture_folders();
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}
