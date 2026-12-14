//! Health score: explainable, evidence-based, and never a black box.
//!
//! Scoring is a pure function over measured facts so it can be unit tested
//! without touching the machine. Each deduction names its evidence and the
//! next step, because a score an operator cannot argue with is useless.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::model::ItemKind;
use crate::store::Store;
use crate::sys;
use crate::timefmt;
use crate::{registry, services};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthFacts {
    pub pending_reboot_reasons: Vec<String>,
    pub stopped_auto_services: Vec<String>,
    pub automatic_services_total: usize,
    pub disk_free_bytes: u64,
    pub disk_total_bytes: u64,
    pub defender_realtime_disabled: bool,
    pub firewall_disabled_profiles: Vec<String>,
    pub snapshots: usize,
    pub latest_snapshot_age_hours: Option<i64>,
    pub audit_ok: bool,
    pub audit_entries: i64,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Deduction {
    pub code: String,
    pub points: i32,
    pub evidence: String,
    pub next_step: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthReport {
    pub score: i32,
    pub grade: String,
    pub headline: String,
    pub deductions: Vec<Deduction>,
    pub facts: BTreeMap<String, String>,
    pub generated_at: i64,
}

fn grade_for(score: i32) -> &'static str {
    if score >= 90 {
        "A"
    } else if score >= 80 {
        "B"
    } else if score >= 70 {
        "C"
    } else if score >= 55 {
        "D"
    } else {
        "F"
    }
}

pub fn score(facts: &HealthFacts) -> HealthReport {
    let mut deductions = Vec::new();

    if !facts.pending_reboot_reasons.is_empty() {
        deductions.push(Deduction {
            code: "pending-reboot".to_string(),
            points: -5 * facts.pending_reboot_reasons.len().min(3) as i32,
            evidence: facts.pending_reboot_reasons.join("; "),
            next_step: "schedule a restart when convenient; OpsForge never restarts the machine itself"
                .to_string(),
        });
    }

    if !facts.stopped_auto_services.is_empty() {
        deductions.push(Deduction {
            code: "stopped-auto-services".to_string(),
            points: -(3 * facts.stopped_auto_services.len().min(8) as i32),
            evidence: format!(
                "{} of {} automatic services are stopped: {}",
                facts.stopped_auto_services.len(),
                facts.automatic_services_total,
                facts.stopped_auto_services.join(", ")
            ),
            next_step: "review each one; starting a service is a separate, approved action"
                .to_string(),
        });
    }

    if facts.disk_total_bytes > 0 {
        let pct = facts.disk_free_bytes as f64 / facts.disk_total_bytes as f64 * 100.0;
        let free_gb = facts.disk_free_bytes as f64 / 1_073_741_824.0;
        if pct < 10.0 {
            deductions.push(Deduction {
                code: "disk-critical".to_string(),
                points: -15,
                evidence: format!("system drive has {free_gb:.1} GB free ({pct:.1}%)"),
                next_step: "run the safe cleanup preview; it only removes regenerable data".to_string(),
            });
        } else if pct < 20.0 {
            deductions.push(Deduction {
                code: "disk-low".to_string(),
                points: -8,
                evidence: format!("system drive has {free_gb:.1} GB free ({pct:.1}%)"),
                next_step: "review disk usage before it becomes urgent".to_string(),
            });
        }
    }

    if facts.defender_realtime_disabled {
        deductions.push(Deduction {
            code: "defender-realtime-off".to_string(),
            points: -15,
            evidence: "the operational Defender value reports real-time protection off".to_string(),
            next_step: "check Windows Security; if a third-party antivirus took over, this is expected. OpsForge will not change security settings for you".to_string(),
        });
    }

    for profile in &facts.firewall_disabled_profiles {
        deductions.push(Deduction {
            code: format!("firewall-off-{profile}"),
            points: -10,
            evidence: format!("the {profile} firewall profile reports EnableFirewall = 0"),
            next_step: "re-enable the firewall profile in Windows Security after checking why it was turned off".to_string(),
        });
    }

    if facts.snapshots == 0 {
        deductions.push(Deduction {
            code: "no-snapshots".to_string(),
            points: -5,
            evidence: "no snapshot exists yet".to_string(),
            next_step: "run `ofg snapshot` to create the first rollback point".to_string(),
        });
    } else if let Some(age) = facts.latest_snapshot_age_hours {
        if age > 7 * 24 {
            deductions.push(Deduction {
                code: "stale-snapshots".to_string(),
                points: -5,
                evidence: format!("the newest snapshot is {age} hours old"),
                next_step: "take a fresh snapshot so a rollback point matches the current machine".to_string(),
            });
        }
    }

    if !facts.audit_ok {
        deductions.push(Deduction {
            code: "audit-chain-broken".to_string(),
            points: -20,
            evidence: "the audit hash chain does not verify".to_string(),
            next_step: "export the audit log and inspect the first broken entry; do not keep making changes"
                .to_string(),
        });
    }

    let penalty: i32 = deductions.iter().map(|d| d.points).sum();
    let score = (100 + penalty).clamp(0, 100);
    let grade = grade_for(score).to_string();
    let headline = if deductions.is_empty() {
        "No deductions: every measured check passed on this machine".to_string()
    } else {
        format!(
            "{} deduction(s) totalling {} points",
            deductions.len(),
            penalty
        )
    };

    let mut facts_summary = BTreeMap::new();
    facts_summary.insert("automatic_services".to_string(), facts.automatic_services_total.to_string());
    facts_summary.insert("stopped_automatic".to_string(), facts.stopped_auto_services.len().to_string());
    facts_summary.insert("snapshots".to_string(), facts.snapshots.to_string());
    facts_summary.insert("audit_entries".to_string(), facts.audit_entries.to_string());
    if facts.disk_total_bytes > 0 {
        facts_summary.insert(
            "disk_free_percent".to_string(),
            format!(
                "{:.1}",
                facts.disk_free_bytes as f64 / facts.disk_total_bytes as f64 * 100.0
            ),
        );
    }
    for note in &facts.notes {
        facts_summary.insert(format!("note_{}", facts_summary.len()), note.clone());
    }

    HealthReport {
        score,
        grade,
        headline,
        deductions,
        facts: facts_summary,
        generated_at: timefmt::now_unix(),
    }
}

fn pending_reboot_reasons() -> Vec<String> {
    let mut reasons = Vec::new();
    let checks = [
        (
            "reg:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending",
            "servicing stack has a pending reboot",
        ),
        (
            "reg:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired",
            "Windows Update requires a restart",
        ),
        (
            "reg:HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager:PendingFileRenameOperations",
            "files are pending replacement at next boot",
        ),
    ];
    for (address, reason) in checks {
        let pending = match registry::read_address(address) {
            Ok(Some((value, _))) if address.ends_with("PendingFileRenameOperations") => {
                !value.trim().is_empty()
            }
            Ok(Some(_)) => true,
            _ => false,
        };
        if pending {
            reasons.push(reason.to_string());
        }
    }
    reasons
}

fn firewall_disabled_profiles() -> Vec<String> {
    let mut out = Vec::new();
    for profile in ["DomainProfile", "StandardProfile", "PublicProfile"] {
        let address = format!(
            "reg:HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\{profile}:EnableFirewall"
        );
        if let Ok(Some((value, _))) = registry::read_address(&address) {
            if value.trim() == "0" {
                out.push(profile.to_string());
            }
        }
    }
    out
}

fn defender_realtime_disabled() -> bool {
    // The operational key is what the engine actually runs with; the policy
    // key can hold a stale value (common after a third-party antivirus install)
    // and is only used when the operational value cannot be read.
    let operational = registry::read_address(
        "reg:HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection:DisableRealtimeMonitoring",
    );
    match operational {
        Ok(Some((value, _))) => value.trim() == "1",
        _ => matches!(
            registry::read_address(
                "reg:HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection:DisableRealtimeMonitoring",
            ),
            Ok(Some((value, _))) if value.trim() == "1"
        ),
    }
}

pub fn collect_facts(store: &Store) -> Result<HealthFacts> {
    let mut facts = HealthFacts {
        pending_reboot_reasons: pending_reboot_reasons(),
        defender_realtime_disabled: defender_realtime_disabled(),
        firewall_disabled_profiles: firewall_disabled_profiles(),
        ..HealthFacts::default()
    };

    let (items, warnings) = services::capture();
    facts.notes.extend(warnings);
    let mut auto_total = 0usize;
    let mut stopped = Vec::new();
    for item in &items {
        if item.kind != ItemKind::Service {
            continue;
        }
        if item.value.as_deref() == Some("auto") {
            auto_total += 1;
            if item.meta.get("state").map(|s| s.as_str()) == Some("stopped") {
                let name = item.address.trim_start_matches("svc:").to_string();
                stopped.push(name);
            }
        }
    }
    facts.automatic_services_total = auto_total;
    facts.stopped_auto_services = stopped;

    match sys::disk_space("C:\\") {
        Ok((free, total)) => {
            facts.disk_free_bytes = free;
            facts.disk_total_bytes = total;
        }
        Err(e) => facts.notes.push(format!("disk free space unavailable: {e}")),
    }

    facts.snapshots = store.snapshot_count()?;
    if let Some(latest) = store.latest_snapshot()? {
        let now = timefmt::now_unix();
        facts.latest_snapshot_age_hours = Some((now - latest.created_at) / 3600);
    }
    let verification = store.verify_audit()?;
    facts.audit_ok = verification.ok;
    facts.audit_entries = verification.entries;

    Ok(facts)
}

pub fn health(store: &Store) -> Result<HealthReport> {
    let facts = collect_facts(store)?;
    Ok(score(&facts))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean() -> HealthFacts {
        HealthFacts {
            automatic_services_total: 100,
            disk_free_bytes: 500 * 1_073_741_824,
            disk_total_bytes: 1000 * 1_073_741_824,
            snapshots: 3,
            latest_snapshot_age_hours: Some(2),
            audit_ok: true,
            audit_entries: 12,
            ..HealthFacts::default()
        }
    }

    #[test]
    fn a_clean_machine_scores_a() {
        let report = score(&clean());
        assert_eq!(report.score, 100);
        assert_eq!(report.grade, "A");
        assert!(report.deductions.is_empty());
    }

    #[test]
    fn every_deduction_is_explained_and_capped() {
        let mut facts = clean();
        facts.pending_reboot_reasons = vec!["a".into(), "b".into(), "c".into(), "d".into()];
        facts.stopped_auto_services = (0..12).map(|i| format!("svc{i}")).collect();
        facts.defender_realtime_disabled = true;
        facts.firewall_disabled_profiles = vec!["StandardProfile".into()];
        facts.disk_free_bytes = 10 * 1_073_741_824;
        facts.audit_ok = false;
        facts.snapshots = 0;
        let report = score(&facts);
        assert_eq!(report.score, 0);
        assert_eq!(report.grade, "F");
        for d in &report.deductions {
            assert!(d.points < 0);
            assert!(!d.evidence.is_empty());
            assert!(!d.next_step.is_empty());
        }
        // Pending reboot is capped at three reasons.
        let reboot = report.deductions.iter().find(|d| d.code == "pending-reboot").expect("reboot deduction");
        assert_eq!(reboot.points, -15);
    }

    #[test]
    fn score_never_goes_negative_or_above_hundred() {
        let mut facts = clean();
        facts.audit_ok = false;
        facts.disk_free_bytes = 0;
        facts.disk_total_bytes = 1000 * 1_073_741_824;
        let report = score(&facts);
        assert!((0..=100).contains(&report.score));
    }
}
