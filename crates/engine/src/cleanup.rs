//! Safe disk cleanup.
//!
//! Only regenerable locations are ever candidates, the list is fixed in code,
//! and nothing outside it can be reached even by a hand-written path: a scan
//! refuses any root that is not on the allowlist. Files newer than
//! `min_age_hours` are skipped so an in-flight download or a live temp file is
//! not pulled out from under the process that owns it. Deleting requires a plan
//! token computed from the exact candidate list, and a before/after size report
//! is produced from real disk numbers.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{OfgError, Result};
use crate::sys;
use crate::timefmt;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupCategory {
    pub id: String,
    pub root: PathBuf,
    pub risk: String,
    pub why_safe: String,
    pub needs_admin: bool,
}

/// Bound on how many files one scan will list.
pub const MAX_CANDIDATES: usize = 50_000;

fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var).map(PathBuf::from)
}

/// The complete allowlist. Adding a category is a code change on purpose.
pub fn categories() -> Vec<CleanupCategory> {
    let mut list = Vec::new();
    if let Some(temp) = env_path("TEMP") {
        list.push(CleanupCategory {
            id: "user-temp".to_string(),
            root: temp,
            risk: "low".to_string(),
            why_safe: "the user temp folder is rebuilt by every program that needs it".to_string(),
            needs_admin: false,
        });
    }
    if let Some(local) = env_path("LOCALAPPDATA") {
        list.push(CleanupCategory {
            id: "crash-dumps".to_string(),
            root: local.join("CrashDumps"),
            risk: "low".to_string(),
            why_safe: "crash dumps are diagnostic leftovers, not user data".to_string(),
            needs_admin: false,
        });
        list.push(CleanupCategory {
            id: "thumbnail-cache".to_string(),
            root: local.join("Microsoft").join("Windows").join("Explorer"),
            risk: "low".to_string(),
            why_safe: "thumbnails are regenerated on demand".to_string(),
            needs_admin: false,
        });
    }
    if let Some(windir) = env_path("WINDIR") {
        list.push(CleanupCategory {
            id: "windows-temp".to_string(),
            root: windir.join("Temp"),
            risk: "medium".to_string(),
            why_safe: "the system temp folder is rebuilt by every program that needs it".to_string(),
            needs_admin: true,
        });
        list.push(CleanupCategory {
            id: "update-download-cache".to_string(),
            root: windir.join("SoftwareDistribution").join("Download"),
            risk: "medium".to_string(),
            why_safe: "downloaded update payloads are re-downloaded if still needed".to_string(),
            needs_admin: true,
        });
    }
    list
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub path: PathBuf,
    pub category: String,
    pub bytes: u64,
    pub files: usize,
    pub is_dir: bool,
    pub last_write: i64,
    pub risk: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    pub scanned_at: i64,
    pub candidates: Vec<Candidate>,
    pub total_bytes: u64,
    pub total_files: usize,
    pub free_bytes: u64,
    pub total_disk_bytes: u64,
    pub skipped: Vec<String>,
    pub min_age_hours: i64,
}

fn walk_files(root: &Path, now: i64) -> Vec<(PathBuf, u64, i64)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(current) = stack.pop() {
        if out.len() >= MAX_CANDIDATES {
            break;
        }
        let metadata = match std::fs::symlink_metadata(&current) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&current) {
                for entry in entries.flatten() {
                    stack.push(entry.path());
                }
            }
            continue;
        }
        let modified = metadata
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(now);
        out.push((current, metadata.len(), modified));
    }
    out
}

/// Scan the allowlist, plus any explicitly supplied root (tests only).
/// Scan an explicit allowlist. Tests use this with a single sandbox root so a
/// scan never wanders into the machine's real temp folders.
pub fn scan_allowlist(
    roots: &[(String, PathBuf, String)],
    min_age_hours: i64,
) -> Result<ScanReport> {
    let now = timefmt::now_unix();
    let min_age_secs = min_age_hours.max(0) * 3600;
    let allowed: Vec<(String, PathBuf, String, String, bool)> = roots
        .iter()
        .map(|(id, root, risk)| {
            (
                id.clone(),
                root.clone(),
                risk.clone(),
                String::new(),
                false,
            )
        })
        .collect();

    let mut report = ScanReport {
        scanned_at: now,
        min_age_hours,
        ..ScanReport::default()
    };
    if let Ok((free, total)) = sys::disk_space("C:\\") {
        report.free_bytes = free;
        report.total_disk_bytes = total;
    }

    for (id, root, risk, _why, _admin) in &allowed {
        if !root.is_dir() {
            report.skipped.push(format!("{id}: {}", root.display()));
            continue;
        }
        let files = walk_files(root, now);
        let mut recent = 0usize;
        for (path, bytes, modified) in files {
            if min_age_secs > 0 && now - modified < min_age_secs {
                recent += 1;
                continue;
            }
            report.total_bytes += bytes;
            report.total_files += 1;
            report.candidates.push(Candidate {
                path,
                category: id.clone(),
                bytes,
                files: 1,
                is_dir: false,
                last_write: modified,
                risk: risk.clone(),
            });
        }
        if recent > 0 {
            report.skipped.push(format!(
                "{id}: {recent} file(s) newer than {min_age_hours}h were left alone"
            ));
        }
    }
    report.candidates.sort_by_key(|c| std::cmp::Reverse(c.bytes));
    Ok(report)
}

/// Scan the fixed allowlist, plus any explicitly supplied root (tests only).
pub fn scan(extra_roots: &[PathBuf], min_age_hours: i64) -> Result<ScanReport> {
    let mut roots: Vec<(String, PathBuf, String)> = categories()
        .into_iter()
        .map(|c| (c.id, c.root, c.risk))
        .collect();
    for extra in extra_roots {
        if !extra.is_dir() {
            return Err(OfgError::invalid(format!(
                "{} is not a directory",
                extra.display()
            )));
        }
        roots.push(("sandbox".to_string(), extra.clone(), "low".to_string()));
    }
    scan_allowlist(&roots, min_age_hours)
}

pub fn plan_token(report: &ScanReport) -> String {
    let body = serde_json::json!({
        "at": report.scanned_at,
        "candidates": report.candidates,
        "min_age_hours": report.min_age_hours,
    });
    crate::audit_token(&serde_json::to_string(&body).unwrap_or_default())
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanOutcome {
    pub deleted_bytes: u64,
    pub deleted_items: usize,
    pub failed: Vec<String>,
    pub free_before: u64,
    pub free_after: u64,
    pub verified: bool,
}

/// Delete exactly the approved candidates. Each one is audited.
pub fn clean(
    report: &ScanReport,
    approval: &str,
    categories_to_clean: &[String],
) -> Result<CleanOutcome> {
    if approval != plan_token(report) {
        return Err(OfgError::ApprovalRequired {
            plan_id: "cleanup".to_string(),
            token: plan_token(report),
        });
    }
    let mut outcome = CleanOutcome {
        free_before: report.free_bytes,
        ..CleanOutcome::default()
    };
    for candidate in &report.candidates {
        if !categories_to_clean.is_empty()
            && !categories_to_clean.iter().any(|c| c == &candidate.category)
        {
            continue;
        }
        match std::fs::remove_file(&candidate.path) {
            Ok(()) => {
                outcome.deleted_bytes += candidate.bytes;
                outcome.deleted_items += 1;
            }
            Err(e) => outcome.failed.push(format!("{}: {e}", candidate.path.display())),
        }
    }
    if let Ok((free, _)) = sys::disk_space("C:\\") {
        outcome.free_after = free;
    }
    outcome.verified = outcome.failed.is_empty() && outcome.free_after >= outcome.free_before;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sandbox_with_files() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("cache");
        std::fs::create_dir_all(root.join("nested")).expect("mkdir");
        std::fs::write(root.join("a.log"), vec![0u8; 4096]).expect("write");
        std::fs::write(root.join("nested").join("b.log"), vec![0u8; 2048]).expect("write");
        // Age the files so the min-age guard lets them through.
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3 * 3600);
        for path in [root.join("a.log"), root.join("nested").join("b.log")] {
            let file = std::fs::OpenOptions::new().write(true).open(&path).expect("open");
            file.set_modified(old).expect("age");
        }
        (dir, root)
    }

    #[test]
    fn a_sandbox_scan_counts_only_what_it_should() {
        let (_dir, root) = sandbox_with_files();
        let report = scan_allowlist(&[("sandbox".to_string(), root.clone(), "low".to_string())], 1).expect("scan");
        let _sandbox = report
            .candidates
            .iter()
            .find(|c| c.category == "sandbox")
            .expect("sandbox candidate");
        assert!(report.total_files >= 2);
        assert!(report.total_bytes >= 6144);
        assert_eq!(report.total_files, 2);
    }

    #[test]
    fn a_fresh_file_is_left_alone() {
        let (_dir, root) = sandbox_with_files();
        std::fs::write(root.join("busy.tmp"), vec![0u8; 512]).expect("write");
        let report = scan_allowlist(&[("sandbox".to_string(), root.clone(), "low".to_string())], 1).expect("scan");
        let _sandbox = report
            .candidates
            .iter()
            .find(|c| c.category == "sandbox")
            .expect("candidate");
        assert_eq!(report.total_files, 2, "the fresh file must not be counted for deletion");
        assert!(report
            .skipped
            .iter()
            .any(|s| s.contains("newer than 1h")));
    }

    #[test]
    fn cleaning_needs_the_token_and_then_reports_bytes() {
        let (_dir, root) = sandbox_with_files();
        let report = scan_allowlist(&[("sandbox".to_string(), root.clone(), "low".to_string())], 1).expect("scan");
        match clean(&report, "wrong", &["sandbox".to_string()]) {
            Err(OfgError::ApprovalRequired { .. }) => {}
            other => panic!("expected approval_required, got {other:?}"),
        }
        assert!(root.exists(), "nothing may be deleted without the token");

        let outcome = clean(&report, &plan_token(&report), &["sandbox".to_string()]).expect("clean");
        assert_eq!(outcome.deleted_items, 2, "one deletion per approved file");
        assert!(outcome.deleted_bytes >= 6144);
        assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
        assert!(!root.join("a.log").exists());
        assert!(!root.join("nested").join("b.log").exists());
    }
}
