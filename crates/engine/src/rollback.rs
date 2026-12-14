//! Rollback: preview, approval, snapshot, execute, verify, audit, undo.
//!
//! A plan is built from two snapshots, stored, and identified by a token that
//! is the hash of its exact contents. Executing requires that token, so an
//! approval can only ever mean the preview the operator saw. Before the first
//! mutation the machine is re-captured and compared with the plan's starting
//! point; if anything drifted the plan is stale and nothing is touched. After
//! the last mutation every touched address is re-read; if any read does not
//! match the target, everything applied is put back and the call fails.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::audit::NewAuditEntry;
use crate::capture;
use crate::config::WatchConfig;
use crate::env;
use crate::error::{OfgError, Result};
use crate::model::{CapturedItem, ItemKind, SnapshotId};
use crate::registry;
use crate::safety::{Decision, Mutation, MutationClass, SafetyContract};
use crate::services;
use crate::store::Store;
use crate::timefmt;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum StepAction {
    /// Set (Some) or delete (None) a value at a registry or env address.
    RestoreValue {
        address: String,
        value: Option<String>,
        value_kind: Option<String>,
    },
    /// Set a service or driver start type.
    RestoreServiceStart { name: String, start: String },
    /// Recorded so the operator can see what cannot be restored,
    /// and why. Never executed.
    Unsupported { address: String, reason: String },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Step {
    pub ordinal: usize,
    pub kind: ItemKind,
    pub address: String,
    /// The value the machine should have now (from the base snapshot).
    pub from: Option<String>,
    /// The value it should have after the rollback.
    pub to: Option<String>,
    pub action: StepAction,
    pub protected: bool,
    pub note: Option<String>,
}

impl Step {
    pub fn executable(&self) -> bool {
        !matches!(self.action, StepAction::Unsupported { .. })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RollbackPlan {
    pub plan_id: String,
    pub token: String,
    pub target_snapshot: SnapshotId,
    pub base_snapshot: SnapshotId,
    pub created_at: i64,
    pub steps: Vec<Step>,
    pub notes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executed_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Value>,
}

impl RollbackPlan {
    pub fn executable_steps(&self) -> impl Iterator<Item = &Step> {
        self.steps.iter().filter(|s| s.executable())
    }

    pub fn is_empty(&self) -> bool {
        self.executable_steps().next().is_none()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct VerifyCheck {
    pub address: String,
    pub expected: Option<String>,
    pub actual: Option<String>,
    pub ok: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RollbackOutcome {
    pub plan_id: String,
    pub token: String,
    pub dry_run: bool,
    pub applied: usize,
    pub skipped: usize,
    pub verified: bool,
    pub auto_rolled_back: bool,
    pub pre_snapshot: Option<SnapshotId>,
    pub post_snapshot: Option<SnapshotId>,
    pub checks: Vec<VerifyCheck>,
    pub audit_seqs: Vec<i64>,
    pub detail: Vec<String>,
}

fn sha256_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn plan_token(target: SnapshotId, base: SnapshotId, steps: &[Step]) -> String {
    let body = serde_json::json!({
        "target": target,
        "base": base,
        "steps": steps,
    });
    let canonical = serde_json::to_string(&body).unwrap_or_default();
    sha256_hex(&canonical)[..16].to_string()
}

fn step_for(
    target_item: Option<&CapturedItem>,
    base_item: Option<&CapturedItem>,
    ordinal: usize,
    contract: &SafetyContract,
) -> Option<Step> {
    let kind = target_item
        .map(|i| i.kind)
        .or_else(|| base_item.map(|i| i.kind))?;
    let address = target_item
        .map(|i| i.address.clone())
        .or_else(|| base_item.map(|i| i.address.clone()))?;
    let from = base_item.and_then(|i| i.value.clone());
    let to = target_item.and_then(|i| i.value.clone());

    let protected = match kind {
        ItemKind::Service | ItemKind::Driver => address
            .split_once(':')
            .map(|(_, name)| contract.is_protected_service(name))
            .unwrap_or(false),
        _ => contract.is_protected_registry(&address),
    };

    let unsupported = |reason: &str| {
        let address = address.clone();
        Step {
            ordinal,
            kind,
            from: from.clone(),
            to: to.clone(),
            action: StepAction::Unsupported {
                address: address.clone(),
                reason: reason.to_string(),
            },
            address,
            protected,
            note: Some(reason.to_string()),
        }
    };

    if protected {
        return Some(unsupported(
            "protected by the safety contract: this value is reported, never written",
        ));
    }

    match kind {
        ItemKind::Service | ItemKind::Driver => {
            let name = address.split_once(':').map(|(_, n)| n.to_string())?;
            Some(Step {
                ordinal,
                kind,
                address,
                from,
                to: to.clone(),
                action: StepAction::RestoreServiceStart {
                    name,
                    start: to.unwrap_or_else(|| "manual".to_string()),
                },
                protected,
                note: None,
            })
        }
        ItemKind::RegistryValue | ItemKind::EnvVar => {
            let value_kind = target_item
                .and_then(|i| i.meta_get("kind").map(|s| s.to_string()))
                .or_else(|| base_item.and_then(|i| i.meta_get("kind").map(|s| s.to_string())));
            Some(Step {
                ordinal,
                kind,
                address: address.clone(),
                from,
                to: to.clone(),
                action: StepAction::RestoreValue {
                    address,
                    value: to,
                    value_kind,
                },
                protected,
                note: None,
            })
        }
        ItemKind::StartupItem => {
            let registry_address = target_item
                .and_then(|i| i.meta_get("registry_address"))
                .or_else(|| base_item.and_then(|i| i.meta_get("registry_address")))?;
            Some(Step {
                ordinal,
                kind,
                address: address.clone(),
                from,
                to: to.clone(),
                action: StepAction::RestoreValue {
                    address: registry_address.to_string(),
                    value: to,
                    value_kind: Some("sz".to_string()),
                },
                protected,
                note: Some(format!("restored through {registry_address}")),
            })
        }
        ItemKind::ScheduledTask => Some(unsupported(
            "task definitions are not captured yet, so a task cannot be restored automatically",
        )),
    }
}

/// Build (and store) a plan that takes the machine back to `target_snapshot`
/// from `base_snapshot` (default: the newest snapshot).
pub fn build_plan(
    store: &mut Store,
    contract: &SafetyContract,
    target_snapshot: SnapshotId,
    base_snapshot: Option<SnapshotId>,
) -> Result<RollbackPlan> {
    let target = store.load_snapshot(target_snapshot)?;
    let base_id = match base_snapshot {
        Some(id) => id,
        None => match store.latest_snapshot()? {
            Some(latest) => latest.id,
            None => {
                return Err(OfgError::invalid(
                    "no snapshot exists to use as the current state; run `ofg snapshot` first",
                ))
            }
        },
    };
    let base = store.load_snapshot(base_id)?;

    let mut target_map: BTreeMap<&str, &CapturedItem> = BTreeMap::new();
    for item in &target.items {
        target_map.insert(item.address.as_str(), item);
    }
    let mut base_map: BTreeMap<&str, &CapturedItem> = BTreeMap::new();
    for item in &base.items {
        base_map.insert(item.address.as_str(), item);
    }

    let mut addresses: Vec<String> = target_map.keys().map(|s| s.to_string()).collect();
    for address in base_map.keys() {
        if !addresses.iter().any(|a| a == address) {
            addresses.push(address.to_string());
        }
    }
    addresses.sort();

    let mut steps = Vec::new();
    let mut ordinal = 0usize;
    for address in addresses {
        let target_item = target_map.get(address.as_str()).copied();
        let base_item = base_map.get(address.as_str()).copied();
        let target_sig = target_item.map(|i| i.signature()).unwrap_or_else(|| "<absent>".to_string());
        let base_sig = base_item.map(|i| i.signature()).unwrap_or_else(|| "<absent>".to_string());
        if target_sig == base_sig {
            continue;
        }
        if let Some(step) = step_for(target_item, base_item, ordinal, contract) {
            steps.push(step);
            ordinal += 1;
        }
    }

    let mut notes = Vec::new();
    if base_id == target_snapshot {
        notes.push("the target is also the newest snapshot: nothing to roll back".to_string());
    }
    let unsupported = steps.iter().filter(|s| !s.executable()).count();
    if unsupported > 0 {
        notes.push(format!(
            "{unsupported} item(s) cannot be restored automatically and are listed with a reason"
        ));
    }
    let now = timefmt::now_unix();
    let token = plan_token(target_snapshot, base_id, &steps);
    let plan = RollbackPlan {
        plan_id: format!("plan-{}-{token}", now),
        token,
        target_snapshot,
        base_snapshot: base_id,
        created_at: now,
        steps,
        notes,
        executed_at: None,
        outcome: None,
    };
    store.save_plan(&plan)?;
    store.append_audit(NewAuditEntry::new(
        "engine",
        "plan.create",
        &plan.plan_id,
        json!({
            "target_snapshot": target_snapshot,
            "base_snapshot": base_id,
            "steps": plan.steps.len(),
            "executable": plan.executable_steps().count(),
            "token": plan.token,
        }),
    ))?;
    Ok(plan)
}

fn mutation_for(step: &Step) -> Option<Mutation> {
    match &step.action {
        StepAction::RestoreServiceStart { name, .. } => Some(Mutation::new(
            MutationClass::ServiceStartType,
            format!("{}:{name}", step.kind.as_str()),
            format!("set {name} start type to {}", step.to.as_deref().unwrap_or("manual")),
        )),
        StepAction::RestoreValue { address, value, .. } => {
            let class = if address.starts_with("env:") || step.kind == ItemKind::EnvVar {
                MutationClass::EnvVar
            } else {
                MutationClass::RegistryValue
            };
            Some(Mutation::new(
                class,
                address.clone(),
                format!(
                    "set {} to {}",
                    step.address,
                    value.as_deref().unwrap_or("<absent>")
                ),
            ))
        }
        StepAction::Unsupported { .. } => None,
    }
}

/// The address verification reads back for a step.
fn verify_address(step: &Step) -> String {
    match &step.action {
        StepAction::RestoreValue { address, .. } => address.clone(),
        _ => step.address.clone(),
    }
}

fn apply_step(step: &Step, value: Option<&str>) -> Result<()> {
    match &step.action {
        StepAction::RestoreValue {
            address,
            value: planned,
            value_kind,
        } => {
            let chosen = value.or(planned.as_deref());
            if let Some((scope, name)) = env::parse_address(address) {
                env::write(scope, &name, chosen)
            } else {
                registry::apply_value(address, chosen, value_kind.as_deref())
            }
        }
        StepAction::RestoreServiceStart { name, start } => {
            services::write_start(name, value.unwrap_or(start))
        }
        StepAction::Unsupported { address, reason } => Err(OfgError::Unsupported(format!(
            "{address}: {reason}"
        ))),
    }
}

fn read_verify(step: &Step) -> Result<Option<String>> {
    let address = verify_address(step);
    if let Some((scope, name)) = env::parse_address(&address) {
        return env::read(scope, &name);
    }
    if let Some(name) = address.strip_prefix("svc:") {
        return services::read_start(name);
    }
    if let Some(name) = address.strip_prefix("drv:") {
        return services::read_start(name);
    }
    if address.starts_with("reg:") {
        return Ok(registry::read_address(&address)?.map(|(text, _)| text));
    }
    Ok(None)
}

/// Restore the machine to `plan.target_snapshot`.
pub fn execute(
    store: &mut Store,
    contract: &SafetyContract,
    cfg: &WatchConfig,
    plan: &RollbackPlan,
    approval: Option<&str>,
    dry_run: bool,
) -> Result<RollbackOutcome> {
    let executable: Vec<&Step> = plan.executable_steps().collect();
    let skipped = plan.steps.len() - executable.len();

    if dry_run {
        let detail = executable
            .iter()
            .map(|s| {
                format!(
                    "would set {} from {} to {}",
                    s.address,
                    s.from.as_deref().unwrap_or("<absent>"),
                    s.to.as_deref().unwrap_or("<absent>")
                )
            })
            .collect();
        return Ok(RollbackOutcome {
            plan_id: plan.plan_id.clone(),
            token: plan.token.clone(),
            dry_run: true,
            applied: 0,
            skipped,
            verified: false,
            auto_rolled_back: false,
            pre_snapshot: None,
            post_snapshot: None,
            checks: Vec::new(),
            audit_seqs: Vec::new(),
            detail,
        });
    }

    match approval {
        Some(token) if token == plan.token => {}
        _ => {
            return Err(OfgError::ApprovalRequired {
                plan_id: plan.plan_id.clone(),
                token: plan.token.clone(),
            })
        }
    }

    // Refuse before touching anything, not halfway through.
    for step in &executable {
        if let Some(mutation) = mutation_for(step) {
            if let Decision::Refuse(reason) = contract.evaluate(&mutation) {
                return Err(OfgError::SafetyRefused(format!("{}: {reason}", step.address)));
            }
        }
    }

    // A rollback point of the machine as it is right now.
    let pre = capture::take_snapshot(
        store,
        cfg,
        &format!("pre-rollback {}", plan.plan_id),
        "engine",
    )?;

    // The plan must still match the machine.
    for step in &executable {
        let current = read_verify(step)?;
        if current != step.from {
            return Err(OfgError::StalePlan {
                plan_id: plan.plan_id.clone(),
                reason: format!(
                    "{} is now {} but the plan expected {}",
                    step.address,
                    current.as_deref().unwrap_or("<absent>"),
                    step.from.as_deref().unwrap_or("<absent>")
                ),
            });
        }
    }

    let mut audit_seqs = Vec::new();
    let mut applied: Vec<&Step> = Vec::new();
    let mut detail = Vec::new();

    for step in &executable {
        match apply_step(step, step.to.as_deref()) {
            Ok(()) => {
                let entry = store.append_audit(NewAuditEntry::new(
                    "engine",
                    "mutation.apply",
                    &step.address,
                    json!({
                        "plan": plan.plan_id,
                        "from": step.from,
                        "to": step.to,
                        "ordinal": step.ordinal,
                    }),
                ))?;
                audit_seqs.push(entry.seq);
                applied.push(step);
                detail.push(format!(
                    "set {} to {}",
                    step.address,
                    step.to.as_deref().unwrap_or("<absent>")
                ));
            }
            Err(e) => {
                let undo = undo_steps(store, &applied)?;
                audit_seqs.extend(undo);
                store.append_audit(NewAuditEntry::new(
                    "engine",
                    "plan.failed",
                    &plan.plan_id,
                    json!({"error": e.to_string(), "auto_rolled_back": true}),
                ))?;
                return Err(e);
            }
        }
    }

    // Verify every touched address against the target values.
    let mut checks = Vec::new();
    for step in &executable {
        let actual = read_verify(step)?;
        checks.push(VerifyCheck {
            address: step.address.clone(),
            expected: step.to.clone(),
            actual: actual.clone(),
            ok: actual == step.to,
        });
    }
    let verified = checks.iter().all(|c| c.ok);

    if !verified {
        let undo = undo_steps(store, &applied)?;
        audit_seqs.extend(undo);
        let failed: Vec<String> = checks
            .iter()
            .filter(|c| !c.ok)
            .map(|c| {
                format!(
                    "{} expected {} got {}",
                    c.address,
                    c.expected.as_deref().unwrap_or("<absent>"),
                    c.actual.as_deref().unwrap_or("<absent>")
                )
            })
            .collect();
        store.append_audit(NewAuditEntry::new(
            "engine",
            "verify.failed",
            &plan.plan_id,
            json!({"failed": failed, "auto_rolled_back": true}),
        ))?;
        return Err(OfgError::VerifyFailed(failed.join("; ")));
    }

    let post = capture::take_snapshot(
        store,
        cfg,
        &format!("post-rollback {}", plan.plan_id),
        "engine",
    )?;

    let outcome = RollbackOutcome {
        plan_id: plan.plan_id.clone(),
        token: plan.token.clone(),
        dry_run: false,
        applied: applied.len(),
        skipped,
        verified: true,
        auto_rolled_back: false,
        pre_snapshot: Some(pre.id),
        post_snapshot: Some(post.id),
        checks,
        audit_seqs,
        detail,
    };
    let mut executed = plan.clone();
    executed.executed_at = Some(timefmt::now_unix());
    executed.outcome = Some(serde_json::to_value(&outcome)?);
    store.save_plan(&executed)?;
    store.append_audit(NewAuditEntry::new(
        "engine",
        "plan.execute",
        &plan.plan_id,
        json!({
            "applied": outcome.applied,
            "skipped": outcome.skipped,
            "verified": true,
            "pre_snapshot": pre.id,
            "post_snapshot": post.id,
        }),
    ))?;
    Ok(outcome)
}

fn undo_steps(store: &mut Store, applied: &[&Step]) -> Result<Vec<i64>> {
    let mut seqs = Vec::new();
    for step in applied.iter().rev() {
        apply_step(step, step.from.as_deref())?;
        let entry = store.append_audit(NewAuditEntry::new(
            "engine",
            "mutation.undo",
            &step.address,
            json!({"restored_to": step.from, "ordinal": step.ordinal}),
        ))?;
        seqs.push(entry.seq);
    }
    Ok(seqs)
}

/// Read every address a snapshot holds and compare with it.
pub fn verify_against(store: &Store, snapshot_id: SnapshotId) -> Result<Vec<VerifyCheck>> {
    let snapshot = store.load_snapshot(snapshot_id)?;
    let mut checks = Vec::new();
    for item in &snapshot.items {
        let step = Step {
            ordinal: 0,
            kind: item.kind,
            address: item.address.clone(),
            from: item.value.clone(),
            to: item.value.clone(),
            action: StepAction::Unsupported {
                address: item.address.clone(),
                reason: "read-only check".to_string(),
            },
            protected: false,
            note: None,
        };
        let actual = match read_verify(&step) {
            Ok(v) => v,
            Err(e) => {
                checks.push(VerifyCheck {
                    address: item.address.clone(),
                    expected: item.value.clone(),
                    actual: Some(format!("<unreadable: {e}>")),
                    ok: false,
                });
                continue;
            }
        };
        let expected = item.value.clone();
        checks.push(VerifyCheck {
            address: item.address.clone(),
            ok: actual == expected,
            expected,
            actual,
        });
    }
    Ok(checks)
}
