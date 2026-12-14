//! Windows services and drivers.
//!
//! The durable configuration of a service is its start type, stored in
//! `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Start`. That is what a
//! time machine can and should restore. Run state (running/stopped) is
//! captured from the SCM for the health score and for context, and is never
//! restored automatically: starting or stopping a service is a separate,
//! separately approved action.

use crate::error::{OfgError, Result};
use crate::model::{CapturedItem, ItemKind};
use crate::registry;
use crate::sys;

pub const SERVICES_KEY: &str = "HKLM\\SYSTEM\\CurrentControlSet\\Services";

pub fn start_type_name(raw: u32) -> &'static str {
    match raw {
        0 => "boot",
        1 => "system",
        2 => "auto",
        3 => "manual",
        4 => "disabled",
        _ => "unknown",
    }
}

pub fn start_type_value(name: &str) -> Option<u32> {
    match name {
        "boot" => Some(0),
        "system" => Some(1),
        "auto" | "automatic" => Some(2),
        "manual" | "demand" => Some(3),
        "disabled" => Some(4),
        _ => None,
    }
}

fn service_key(name: &str) -> String {
    format!("reg:{SERVICES_KEY}\\{name}")
}

fn read_dword(address: &str) -> Option<u32> {
    match registry::read_address(address) {
        Ok(Some((text, _))) => text.trim().parse::<u32>().ok(),
        _ => None,
    }
}

/// Capture every service and driver with its start type and, when the SCM is
/// reachable, its current run state.
///
/// Returns `(items, warnings)`. A failure to read the SCM is a warning, not a
/// failure: the start types are still real and complete.
pub fn capture() -> (Vec<CapturedItem>, Vec<String>) {
    let mut warnings = Vec::new();
    let states = match sys::service_states() {
        Ok(map) => map,
        Err(e) => {
            warnings.push(format!("service run state unavailable: {e}"));
            std::collections::BTreeMap::new()
        }
    };

    let mut items = Vec::new();
    let root = match registry::parse_spec(SERVICES_KEY) {
        Ok(spec) => spec,
        Err(e) => {
            warnings.push(format!("services key unreadable: {e}"));
            return (items, warnings);
        }
    };

    let hive = winreg::enums::HKEY_LOCAL_MACHINE;
    let key = match winreg::RegKey::predef(hive)
        .open_subkey_with_flags(&root.path, winreg::enums::KEY_READ | winreg::enums::KEY_WOW64_64KEY)
    {
        Ok(k) => k,
        Err(e) => {
            warnings.push(format!("{SERVICES_KEY} unreadable: {e}"));
            return (items, warnings);
        }
    };

    let mut names: Vec<String> = match key.enum_keys().collect::<std::io::Result<Vec<_>>>() {
        Ok(list) => list,
        Err(e) => {
            warnings.push(format!("services key cannot be enumerated: {e}"));
            return (items, warnings);
        }
    };
    names.sort();

    let mut unreadable = 0usize;
    for name in names {
        let base = service_key(&name);
        let start_raw = match read_dword(&format!("{base}:Start")) {
            Some(v) => v,
            None => {
                unreadable += 1;
                continue;
            }
        };
        let kind_raw = read_dword(&format!("{base}:Type"));
        let is_driver = matches!(kind_raw, Some(k) if k & 0x3 != 0);
        let display = registry::read_address(&format!("{base}:DisplayName"))
            .ok()
            .flatten()
            .map(|(v, _)| v)
            .unwrap_or_else(|| name.clone());

        let mut item = CapturedItem::present(
            if is_driver { ItemKind::Driver } else { ItemKind::Service },
            format!("{}:{}", if is_driver { "drv" } else { "svc" }, name),
            start_type_name(start_raw),
        );
        item.meta.insert("display".to_string(), display);
        item.meta.insert(
            "kind".to_string(),
            match kind_raw.unwrap_or(0) {
                0x1 => "kernel-driver".to_string(),
                0x2 => "file-system-driver".to_string(),
                0x4 => "adapter".to_string(),
                0x8 => "recognizer-driver".to_string(),
                0x10 => "win32-own-process".to_string(),
                0x20 => "win32-share-process".to_string(),
                0x110 => "interactive".to_string(),
                other => format!("type-{other}"),
            },
        );
        if let Some(state) = states.get(&name.to_ascii_lowercase()) {
            item.meta.insert("state".to_string(), state.clone());
        }
        items.push(item);
    }

    if unreadable > 0 {
        warnings.push(format!(
            "{unreadable} service entries had no readable Start value and were skipped"
        ));
    }
    (items, warnings)
}

/// Set a service or driver start type through the registry value Windows uses.
pub fn write_start(name: &str, start: &str) -> Result<()> {
    let raw = start_type_value(start)
        .ok_or_else(|| OfgError::invalid(format!("{start:?} is not a service start type")))?;
    registry::apply_value(
        &format!("reg:{SERVICES_KEY}\\{name}:Start"),
        Some(&raw.to_string()),
        Some("dword"),
    )
}

pub fn read_start(name: &str) -> Result<Option<String>> {
    match registry::read_address(&format!("reg:{SERVICES_KEY}\\{name}:Start"))? {
        Some((text, _)) => Ok(text
            .trim()
            .parse::<u32>()
            .ok()
            .map(|v| start_type_name(v).to_string())),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_types_round_trip() {
        for (raw, name) in [(0u32, "boot"), (1, "system"), (2, "auto"), (3, "manual"), (4, "disabled")] {
            assert_eq!(start_type_name(raw), name);
            assert_eq!(start_type_value(name), Some(raw));
        }
        assert_eq!(start_type_value("sometimes"), None);
    }

    #[cfg(windows)]
    #[test]
    fn captures_a_real_service_table() {
        let (items, warnings) = capture();
        assert!(items.len() > 100, "expected a full service table, got {}", items.len());
        assert!(items.iter().any(|i| i.address.eq_ignore_ascii_case("svc:Spooler")));
        assert!(items.iter().any(|i| i.kind == ItemKind::Driver));
        // Start types must be real values, never empty.
        assert!(items.iter().all(|i| i.value.is_some()));
        assert!(warnings.len() <= 2, "unexpected warnings: {warnings:?}");
    }

    #[cfg(windows)]
    #[test]
    fn reads_a_known_start_type() {
        let start = read_start("RpcSs").expect("read RpcSs");
        assert_eq!(start.as_deref(), Some("auto"));
    }
}
