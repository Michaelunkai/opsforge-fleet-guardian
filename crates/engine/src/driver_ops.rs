//! Restoring driver and service start types, with the full mutation contract:
//! preview -> restore point -> approval token -> apply -> verify -> audit -> undo.
//!
//! The plan is built by comparing a driver backup with the live machine. Every
//! step passes the safety contract first, so a protected service is refused
//! before anything is created, let alone applied. Applying also takes a restore
//! point and a snapshot first, verifies each start type afterwards, and puts
//! everything back if verification fails.

use serde::{Deserialize, Serialize};

use crate::audit::NewAuditEntry;
use crate::capture;
use crate::config::WatchConfig;
use crate::drivers::DriverBackup;
use crate::error::{OfgError, Result};
use crate::restore_points;
use crate::safety::{Decision, Mutation, MutationClass, SafetyContract};
use crate::services;
use crate::store::Store;
use crate::timefmt;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverStep {
    pub name: String,
    pub from: String,
    pub to: String,
    pub decision: String,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverPlan {
    pub plan_id: String,
    pub token: String,
    pub created_at: i64,
    pub steps: Vec<DriverStep>,
    pub notes: Vec<String>,
}

impl DriverPlan {
    pub fn executable(&self) -> impl Iterator<Item = &DriverStep> {
        self.steps.iter().filter(|s| s.decision == "allow")
    }

    pub fn refused(&self) -> impl Iterator<Item = &DriverStep> {
        self.steps.iter().filter(|s| s.decision == "refuse")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverOutcome {
    pub plan_id: String,
    pub applied: usize,
    pub refused: usize,
    pub verified: bool,
    pub restore_point: Option<String>,
    pub pre_snapshot: Option<i64>,
    pub auto_undone: bool,
}

/// Build a plan that brings the live start types back to the backup.
pub fn build_plan(
    backup: &DriverBackup,
    contract: &SafetyContract,
    only: Option<&str>,
) -> DriverPlan {
    let mut steps = Vec::new();
    for record in &backup.drivers {
        if let Some(only) = only {
            if !record.name.eq_ignore_ascii_case(only) {
                continue;
            }
        }
        let live = match services::read_start(&record.name) {
            Ok(Some(start)) => start,
            Ok(None) => {
                steps.push(DriverStep {
                    name: record.name.clone(),
                    from: "<missing>".to_string(),
                    to: record.start_type.clone(),
                    decision: "refuse".to_string(),
                    reason: Some("the service or driver no longer exists on this machine".to_string()),
                });
                continue;
            }
            Err(e) => {
                steps.push(DriverStep {
                    name: record.name.clone(),
                    from: "<unreadable>".to_string(),
                    to: record.start_type.clone(),
                    decision: "refuse".to_string(),
                    reason: Some(e.to_string()),
                });
                continue;
            }
        };
        if live == record.start_type {
            continue;
        }
        let mutation = Mutation::new(
            MutationClass::Driver,
            format!("drv:{}", record.name),
            format!("set {} start type to {}", record.name, record.start_type),
        );
        let (decision, reason) = match contract.evaluate(&mutation) {
            Decision::Refuse(reason) => ("refuse", Some(reason)),
            Decision::Allow | Decision::NeedsApproval => ("allow", None),
        };
        steps.push(DriverStep {
            name: record.name.clone(),
            from: live,
            to: record.start_type.clone(),
            decision: decision.to_string(),
            reason,
        });
    }
    steps.sort_by(|a, b| a.name.cmp(&b.name));
    let created_at = timefmt::now_unix();
    let body = serde_json::json!({"created_at": created_at, "steps": steps});
    let token = crate::audit_token(&serde_json::to_string(&body).unwrap_or_default());
    let mut notes = Vec::new();
    let refused = steps.iter().filter(|s| s.decision == "refuse").count();
    if refused > 0 {
        notes.push(format!(
            "{refused} step(s) are refused by the safety contract and will not be touched"
        ));
    }
    if steps.is_empty() {
        notes.push("the live machine already matches the backup".to_string());
    }
    DriverPlan {
        plan_id: format!("drivers-{created_at}-{}", &token[..8]),
        token,
        created_at,
        steps,
        notes,
    }
}

/// Apply an approved plan. Creates a restore point and a snapshot first.
pub fn apply(
    store: &mut Store,
    cfg: &WatchConfig,
    plan: &DriverPlan,
    approval: &str,
    dry_run: bool,
) -> Result<DriverOutcome> {
    let steps: Vec<&DriverStep> = plan.executable().collect();
    let refused = plan.refused().count();
    if dry_run {
        return Ok(DriverOutcome {
            plan_id: plan.plan_id.clone(),
            applied: 0,
            refused,
            verified: false,
            restore_point: None,
            pre_snapshot: None,
            auto_undone: false,
        });
    }
    if approval != plan.token {
        return Err(OfgError::ApprovalRequired {
            plan_id: plan.plan_id.clone(),
            token: plan.token.clone(),
        });
    }
    if steps.is_empty() {
        return Ok(DriverOutcome {
            plan_id: plan.plan_id.clone(),
            applied: 0,
            refused,
            verified: true,
            restore_point: None,
            pre_snapshot: None,
            auto_undone: false,
        });
    }

    // 1. A system restore point, when the machine can make one.
    let restore_point = match restore_points::create(&format!("OpsForge driver restore {}", plan.plan_id)) {
        Ok(message) => Some(message),
        Err(e) => {
            let reason = e.report();
            return Err(OfgError::SafetyRefused(format!(
                "refusing to change driver start types without a restore point: {}",
                reason.why
            )));
        }
    };

    // 2. A snapshot of the machine as it is now.
    let pre = capture::take_snapshot(store, cfg, &format!("pre-driver-change {}", plan.plan_id), "engine")?;

    // 3. Apply, then verify every step.
    let mut applied: Vec<&DriverStep> = Vec::new();
    for step in &steps {
        match services::write_start(&step.name, &step.to) {
            Ok(()) => {
                store.append_audit(NewAuditEntry::new(
                    "engine",
                    "driver.start.apply",
                    &step.name,
                    serde_json::json!({"from": step.from, "to": step.to, "plan": plan.plan_id}),
                ))?;
                applied.push(step);
            }
            Err(e) => {
                undo(store, &applied)?;
                return Err(e);
            }
        }
    }

    let mut failed = Vec::new();
    for step in &applied {
        match services::read_start(&step.name) {
            Ok(Some(start)) if start == step.to => {}
            Ok(other) => failed.push(format!(
                "{} expected {} got {}",
                step.name,
                step.to,
                other.unwrap_or_else(|| "<absent>".to_string())
            )),
            Err(e) => failed.push(format!("{} unreadable: {e}", step.name)),
        }
    }
    if !failed.is_empty() {
        undo(store, &applied)?;
        store.append_audit(NewAuditEntry::new(
            "engine",
            "driver.start.verify_failed",
            &plan.plan_id,
            serde_json::json!({"failed": failed}),
        ))?;
        return Err(OfgError::VerifyFailed(failed.join("; ")));
    }

    store.append_audit(NewAuditEntry::new(
        "engine",
        "driver.start.plan_executed",
        &plan.plan_id,
        serde_json::json!({"applied": applied.len(), "restore_point": restore_point}),
    ))?;
    Ok(DriverOutcome {
        plan_id: plan.plan_id.clone(),
        applied: applied.len(),
        refused,
        verified: true,
        restore_point,
        pre_snapshot: Some(pre.id),
        auto_undone: false,
    })
}

fn undo(store: &mut Store, applied: &[&DriverStep]) -> Result<()> {
    for step in applied.iter().rev() {
        services::write_start(&step.name, &step.from)?;
        store.append_audit(NewAuditEntry::new(
            "engine",
            "driver.start.undo",
            &step.name,
            serde_json::json!({"restored_to": step.from}),
        ))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drivers::{DriverBackup, DriverRecord, BACKUP_SCHEMA};

    fn record(name: &str, start: &str) -> DriverRecord {
        DriverRecord {
            name: name.to_string(),
            display: name.to_string(),
            image_path: None,
            start_type: start.to_string(),
            driver_type: "kernel-driver".to_string(),
            delayed_auto_start: false,
        }
    }

    fn backup(drivers: Vec<DriverRecord>) -> DriverBackup {
        DriverBackup {
            schema: BACKUP_SCHEMA,
            created_at: 0,
            computer: "TEST".to_string(),
            driver_count: drivers.len(),
            drivers,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn protected_services_are_refused_in_the_plan() {
        let plan = build_plan(
            &backup(vec![record("bfe", "disabled"), record("mpssvc", "disabled")]),
            &SafetyContract::with_defaults(),
            None,
        );
        assert!(!plan.steps.is_empty(), "{plan:?}");
        assert_eq!(plan.refused().count(), plan.steps.len());
        for step in &plan.steps {
            assert!(step.decision == "refuse");
            assert!(step.reason.as_deref().unwrap_or_default().contains("protected"));
        }
        assert!(plan.executable().count() == 0);
    }

    #[test]
    fn an_executable_step_needs_the_token() {
        let plan = build_plan(
            &backup(vec![record("disk", "manual")]),
            &SafetyContract::with_defaults(),
            Some("disk"),
        );
        // disk is boot on every Windows box, so this is either a real drift step
        // or no step at all; either way a wrong token must never apply anything.
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(&dir.path().join("fleet.db")).expect("store");
        let cfg = WatchConfig::default();
        let result = apply(&mut store, &cfg, &plan, "wrong-token", false);
        match result {
            Err(OfgError::ApprovalRequired { .. }) => {}
            Err(OfgError::SafetyRefused(_)) | Ok(_) => {
                // No executable step (machine already matches) is acceptable.
                assert!(plan.executable().count() == 0, "{plan:?}");
            }
            Err(other) => panic!("unexpected: {other}"),
        }
    }

    #[test]
    fn a_dry_run_never_changes_anything() {
        let plan = build_plan(
            &backup(vec![record("disk", "disabled")]),
            &SafetyContract::with_defaults(),
            Some("disk"),
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(&dir.path().join("fleet.db")).expect("store");
        let before = services::read_start("disk").expect("read disk");
        let outcome = apply(&mut store, &WatchConfig::default(), &plan, &plan.token, true).expect("dry run");
        assert_eq!(outcome.applied, 0);
        assert!(!outcome.verified);
        assert_eq!(services::read_start("disk").expect("read disk"), before);
    }
}
