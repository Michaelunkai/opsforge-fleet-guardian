//! Environment variables (user and machine scope).
//!
//! Both scopes live in the registry, so capture and rollback reuse the
//! registry module. A write only changes the stored value; already running
//! processes keep the old environment until they restart, which the CLI says
//! instead of implying a live change.

use crate::error::{OfgError, Result};
use crate::model::{CapturedItem, ItemKind};
use crate::registry;

pub const USER_ENV_KEY: &str = "HKCU\\Environment";
pub const MACHINE_ENV_KEY: &str =
    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvScope {
    User,
    Machine,
}

impl EnvScope {
    pub fn as_str(self) -> &'static str {
        match self {
            EnvScope::User => "user",
            EnvScope::Machine => "machine",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "user" | "hkcu" => Some(EnvScope::User),
            "machine" | "system" | "hklm" => Some(EnvScope::Machine),
            _ => None,
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            EnvScope::User => USER_ENV_KEY,
            EnvScope::Machine => MACHINE_ENV_KEY,
        }
    }
}

pub fn address(scope: EnvScope, name: &str) -> String {
    format!("env:{}:{}", scope.as_str(), name)
}

pub fn parse_address(address: &str) -> Option<(EnvScope, String)> {
    let rest = address.strip_prefix("env:")?;
    let (scope, name) = rest.split_once(':')?;
    Some((EnvScope::parse(scope)?, name.to_string()))
}

fn registry_address(scope: EnvScope, name: &str) -> String {
    format!("reg:{}:{}", scope.key(), name)
}

fn capture_scope(scope: EnvScope) -> Result<Vec<CapturedItem>> {
    let raw = registry::capture_spec(scope.key())?;
    let mut items = Vec::new();
    for item in raw {
        // The key existence marker is not a variable.
        let Ok((_, _, Some(name))) = registry::split_address(&item.address) else {
            continue;
        };
        let mut captured = CapturedItem::present(
            ItemKind::EnvVar,
            address(scope, &name),
            item.value.clone().unwrap_or_default(),
        );
        captured
            .meta
            .insert("scope".to_string(), scope.as_str().to_string());
        if let Some(kind) = item.meta.get("kind") {
            captured.meta.insert("kind".to_string(), kind.clone());
        }
        items.push(captured);
    }
    Ok(items)
}

pub fn capture_user() -> Result<Vec<CapturedItem>> {
    capture_scope(EnvScope::User)
}

pub fn capture_machine() -> Result<Vec<CapturedItem>> {
    capture_scope(EnvScope::Machine)
}

/// Set or delete one variable. `None` deletes it.
pub fn write(scope: EnvScope, name: &str, value: Option<&str>) -> Result<()> {
    if name.trim().is_empty() {
        return Err(OfgError::invalid("environment variable name is empty"));
    }
    registry::apply_value(&registry_address(scope, name), value, Some("sz"))
}

pub fn read(scope: EnvScope, name: &str) -> Result<Option<String>> {
    match registry::read_address(&registry_address(scope, name))? {
        Some((text, _kind)) => Ok(Some(text)),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_round_trip() {
        let a = address(EnvScope::User, "PATH");
        assert_eq!(a, "env:user:PATH");
        assert_eq!(parse_address(&a), Some((EnvScope::User, "PATH".to_string())));
        assert_eq!(
            parse_address("env:system:TEMP"),
            Some((EnvScope::Machine, "TEMP".to_string()))
        );
        assert_eq!(parse_address("env:nope:X"), None);
    }

    #[cfg(windows)]
    #[test]
    fn captures_the_real_user_environment() {
        let items = capture_user().expect("capture user env");
        assert!(!items.is_empty(), "a Windows profile has at least PATH and TEMP");
        assert!(items.iter().all(|i| i.kind == ItemKind::EnvVar));
        assert!(items
            .iter()
            .any(|i| i.address.eq_ignore_ascii_case("env:user:PATH")));
    }
}
