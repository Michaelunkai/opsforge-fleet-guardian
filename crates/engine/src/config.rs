//! Runtime configuration and well-known paths.
//!
//! Config lives in `%LOCALAPPDATA%\OpsForge\config.json`. Nothing here is
//! remote: no telemetry, no account, no cloud call, per DEMANDS.md.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{OfgError, Result};

/// Registry keys captured verbatim on every snapshot. Add your own; the
/// addresses use the `HKCU\...` / `HKLM\...` spelling and may end in `\**` to
/// walk subkeys recursively.
pub const DEFAULT_REGISTRY_WATCH: &[&str] = &[
    "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
    "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchConfig {
    /// Extra registry keys to capture (beyond the built-in environment, Run
    /// keys and service table).
    pub registry_watch: Vec<String>,
    pub watch_user_environment: bool,
    pub watch_machine_environment: bool,
    pub watch_services: bool,
    pub watch_drivers: bool,
    pub watch_run_keys: bool,
    pub watch_startup_folders: bool,
    pub watch_scheduled_tasks: bool,
    /// Snapshots to keep before the oldest are pruned. Bounded retention is a
    /// DEMANDS.md engineering requirement; 0 disables pruning.
    pub retention: usize,
    /// Extra service names the operator wants protected, on top of the
    /// built-in critical list.
    pub protected_services: Vec<String>,
    /// Watchdogs evaluated by `ofg watch`. Empty by default: nothing is watched
    /// unless the operator says so.
    pub watchdogs: Vec<crate::watchdog::WatchRule>,
    /// Where incidents are delivered. Empty means nothing is sent anywhere.
    pub notify: crate::notify::NotifierConfig,
    /// Automation rules. Empty means nothing runs on its own.
    pub automations: Vec<crate::automation::AutomationRule>,
    /// Local hours when nothing automated runs, e.g. [22, 7].
    pub quiet_hours: Option<(u8, u8)>,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            registry_watch: DEFAULT_REGISTRY_WATCH.iter().map(|s| s.to_string()).collect(),
            watch_user_environment: true,
            watch_machine_environment: true,
            watch_services: true,
            watch_drivers: true,
            watch_run_keys: true,
            watch_startup_folders: true,
            watch_scheduled_tasks: true,
            retention: 50,
            protected_services: Vec::new(),
            watchdogs: Vec::new(),
            notify: Default::default(),
            automations: Vec::new(),
            quiet_hours: None,
        }
    }
}

impl WatchConfig {
    pub fn load_or_default() -> Self {
        match Self::load_from(&config_path()) {
            Ok(cfg) => cfg,
            Err(err) => {
                // A broken config must not stop the product; it is reported by
                // the CLI banner instead of being silently ignored.
                eprintln!(
                    "warning: could not read {}: {err}; using defaults",
                    config_path().display()
                );
                Self::default()
            }
        }
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)?;
        let mut cfg: Self = serde_json::from_str(&raw)?;
        cfg.registry_watch
            .retain(|spec| !spec.trim().is_empty());
        Ok(cfg)
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let raw = serde_json::to_string_pretty(self)?;
        std::fs::write(path, raw)?;
        Ok(())
    }

    /// Validation used by `ofg config check`: a typo in a watch spec should be
    /// reported when the config is written, not at snapshot time.
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for spec in &self.registry_watch {
            if let Err(e) = crate::registry::parse_spec(spec) {
                problems.push(format!("registry_watch entry {spec:?}: {e}"));
            }
        }
        if self.retention > 1000 {
            problems.push("retention above 1000 snapshots is not supported".to_string());
        }
        problems
    }
}

/// `%OFG_DATA_DIR%` if set (used by tests), else `%LOCALAPPDATA%\OpsForge`,
/// else `./.opsforge`.
pub fn data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("OFG_DATA_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            return PathBuf::from(local).join("OpsForge");
        }
    }
    PathBuf::from(".opsforge")
}

pub fn config_path() -> PathBuf {
    data_dir().join("config.json")
}

pub fn default_db_path() -> PathBuf {
    data_dir().join("fleet.db")
}

pub fn ensure_data_dir() -> Result<PathBuf> {
    let dir = data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| {
        OfgError::store(format!(
            "cannot create data directory {}: {e}",
            dir.display()
        ))
    })?;
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane_and_valid() {
        let cfg = WatchConfig::default();
        assert!(cfg.retention >= 10);
        assert!(cfg.validate().is_empty(), "{:?}", cfg.validate());
        assert!(cfg.watch_services);
    }

    #[test]
    fn roundtrip_through_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.json");
        let mut cfg = WatchConfig {
            retention: 7,
            ..WatchConfig::default()
        };
        cfg.registry_watch.push("HKCU\\Software\\OpsForge\\Sandbox".to_string());
        cfg.save_to(&path).expect("save");
        let back = WatchConfig::load_from(&path).expect("load");
        assert_eq!(back.retention, 7);
        assert!(back
            .registry_watch
            .iter()
            .any(|s| s.contains("Sandbox")));
    }

    #[test]
    fn missing_file_falls_back_to_defaults() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = WatchConfig::load_from(&dir.path().join("nope.json")).expect("default");
        assert_eq!(cfg.retention, WatchConfig::default().retention);
    }

    #[test]
    fn invalid_spec_is_reported() {
        let mut cfg = WatchConfig::default();
        cfg.registry_watch.push("NOTAHIVE\\x".to_string());
        let problems = cfg.validate();
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("NOTAHIVE"));
    }
}
