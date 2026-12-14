//! System Restore points: capability, listing and creation.
//!
//! Everything here shells out to PowerShell with `-NoProfile -NonInteractive`,
//! so it never opens a window, never loads a profile and never waits for input.
//! Reading the capability and listing points is read-only and safe. Creating a
//! point changes the machine, so the CLI only does it with an explicit `--apply`
//! and the engine refuses when the machine cannot do it and says why.

use serde::{Deserialize, Serialize};

use crate::error::{OfgError, Result};
use crate::registry;
use crate::sys;
use crate::timefmt;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePoint {
    pub sequence: i64,
    pub description: String,
    pub created_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreCapability {
    /// True when this process can write machine-wide state.
    pub elevated: bool,
    /// True when System Protection is configured on for the system drive.
    pub system_restore_enabled: bool,
    /// True only when both of the above hold.
    pub can_create: bool,
    /// Plain-language reasons for whatever is missing.
    pub notes: Vec<String>,
}

fn run_powershell(script: &str) -> Result<String> {
    let output = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .output()
        .map_err(|e| OfgError::capture("powershell", e.to_string()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(OfgError::capture(
            "powershell",
            if stderr.is_empty() {
                format!("exit code {:?}", output.status.code())
            } else {
                stderr
            },
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn system_restore_enabled() -> (bool, Vec<String>) {
    let mut notes = Vec::new();
    // `DisableSR = 1` turns System Restore off machine-wide.
    if matches!(
        registry::read_address(
            "reg:HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SystemRestore:DisableSR"
        ),
        Ok(Some((value, _))) if value.trim() == "1"
    ) {
        notes.push("System Restore is disabled by policy (DisableSR = 1)".to_string());
        return (false, notes);
    }
    // A session interval of 0 disables automatic points but manual ones still work,
    // so it is reported rather than treated as a blocker.
    if let Ok(Some((value, _))) = registry::read_address(
        "reg:HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SystemRestore:RPSessionInterval",
    ) {
        if value.trim() == "0" {
            notes.push(
                "automatic restore points are off (RPSessionInterval = 0); manual points still work"
                    .to_string(),
            );
        }
    }
    (true, notes)
}

pub fn capability() -> RestoreCapability {
    let elevated = registry::can_write_machine_registry();
    let (enabled, mut notes) = system_restore_enabled();
    if !elevated {
        notes.push(
            "this process is not elevated: creating a restore point needs administrator rights"
                .to_string(),
        );
    }
    if !sys::is_windows() {
        notes.push("System Restore exists only on Windows".to_string());
    }
    RestoreCapability {
        elevated,
        system_restore_enabled: enabled,
        can_create: elevated && enabled && sys::is_windows(),
        notes,
    }
}

pub fn list(limit: usize) -> Result<Vec<RestorePoint>> {
    let script = format!(
        "$ErrorActionPreference='Stop'; Get-ComputerRestorePoint | Sort-Object -Property SequenceNumber -Descending | Select-Object -First {} SequenceNumber,Description,CreationTime | ConvertTo-Json -Compress",
        limit.clamp(1, 200)
    );
    let raw = run_powershell(&script)?;
    if raw.trim().is_empty() || raw.trim() == "null" {
        return Ok(Vec::new());
    }
    let value: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| OfgError::invalid(format!("unexpected restore point list: {e}")))?;
    let rows = match value {
        serde_json::Value::Array(rows) => rows,
        single => vec![single],
    };
    let mut out = Vec::new();
    for row in rows {
        let created = row
            .get("CreationTime")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        out.push(RestorePoint {
            sequence: row.get("SequenceNumber").and_then(|v| v.as_i64()).unwrap_or(0),
            description: row
                .get("Description")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            created_at: created,
        });
    }
    Ok(out)
}

/// Create a restore point. Refuses with the reason when the machine cannot.
pub fn create(description: &str) -> Result<String> {
    let capability = capability();
    if !capability.can_create {
        return Err(OfgError::SafetyRefused(format!(
            "cannot create a restore point here: {}",
            capability.notes.join("; ")
        )));
    }
    let safe: String = description
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || c.is_ascii_whitespace() || *c == '-' || *c == '_')
        .collect();
    if safe.trim().is_empty() {
        return Err(OfgError::invalid("a restore point needs a description"));
    }
    let script = format!(
        "$ErrorActionPreference='Stop'; Checkpoint-Computer -Description '{safe}' -RestorePointType 'MODIFY_SETTINGS'; 'created'"
    );
    let output = run_powershell(&script)?;
    if !output.contains("created") {
        return Err(OfgError::capture(
            "system-restore",
            format!("Checkpoint-Computer answered: {output}"),
        ));
    }
    Ok(format!(
        "restore point created at {}",
        timefmt::local_human(timefmt::now_unix())
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_never_claims_more_than_it_can() {
        let capability = capability();
        assert_eq!(
            capability.can_create,
            capability.elevated && capability.system_restore_enabled && sys::is_windows()
        );
        if !capability.can_create {
            assert!(!capability.notes.is_empty(), "a refusal must explain itself");
        }
    }

    #[cfg(windows)]
    #[test]
    fn listing_restore_points_does_not_fail() {
        // Zero points is a valid answer on a machine with System Protection off.
        match list(5) {
            Ok(points) => {
                for point in points {
                    assert!(!point.description.is_empty());
                }
            }
            Err(e) => panic!("listing restore points failed: {e}"),
        }
    }
}
